package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/apimgr/whois/src/config"
	runtimeinfo "github.com/apimgr/whois/src/runtime"
	"golang.org/x/net/publicsuffix"
)

// alwaysTrustedCIDRs is the set of CIDRs that are always trusted as reverse-proxy
// peers, regardless of the trusted_proxies.additional config (AI.md PART 12).
var alwaysTrustedCIDRs = []string{
	"127.0.0.0/8",
	"::1/128",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"fc00::/7",
	"169.254.0.0/16",
	"fe80::/10",
}

// isTrustedPeer reports whether peerIP is in the always-trusted private ranges or
// in the additional allow-list from trusted_proxies config (AI.md PART 12).
// DNS-name entries in additional are not resolved here — callers should pre-resolve
// them at startup. IP and CIDR string formats are supported.
func isTrustedPeer(peerIP string, additional []string) bool {
	ip := net.ParseIP(peerIP)
	if ip == nil {
		return false
	}
	for _, cidr := range alwaysTrustedCIDRs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(ip) {
			return true
		}
	}
	for _, entry := range additional {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			_, network, err := net.ParseCIDR(entry)
			if err != nil {
				continue
			}
			if network.Contains(ip) {
				return true
			}
		} else {
			if entryIP := net.ParseIP(entry); entryIP != nil && entryIP.Equal(ip) {
				return true
			}
		}
	}
	return false
}

// IsTrustedPeer is the exported form of isTrustedPeer for use outside this package.
func IsTrustedPeer(peerIP string, additional []string) bool {
	return isTrustedPeer(peerIP, additional)
}

// GetURLVars resolves the effective proto, fqdn, and port for the given request.
//
// Resolution order per AI.md PART 12:
//
// FQDN:
//
//	Priority 0 – Tor request (Host == tor.onion_address); always http, no port
//	Priority 1 – X-Forwarded-Host (trusted peer only)
//	Priority 2 – X-Real-Host / X-Original-Host (trusted peer only)
//	Priority 3 – r.Host
//	Priority 4 – server.fqdn from config
//
// Proto (trusted peer only):
//
//	Priority 1 – X-Forwarded-Proto
//	Priority 2 – X-Forwarded-Ssl=on / X-Url-Scheme
//	Priority 3 – "https" if TLS is enabled in config; else "http"
//
// Port:
//
//	Priority 1 – X-Forwarded-Port (trusted peer only)
//	Priority 2 – port embedded in Host
//	Standard ports 80 and 443 are always stripped (never appended).
func (s *Server) GetURLVars(r *http.Request) (proto, fqdn, port string) {
	peerHost := requestPeerIP(r)
	trusted := s.isTrustedRequestPeer(peerHost)
	domains := runtimeinfo.GetAllDomains()
	proxyHost := ""

	// Priority 0: Tor detection bypasses the proxy header gate entirely.
	if torService := s.currentTor(); torService != nil {
		onionAddr := torService.OnionAddress()
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if onionAddr != "" && strings.EqualFold(host, onionAddr) {
			return "http", onionAddr, ""
		}
	}
	if isI2PRequest, _ := r.Context().Value(i2pRequestContextKey{}).(bool); isI2PRequest {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if svc := s.currentI2P(); svc != nil && svc.Address() != "" {
			host = svc.Address()
		}
		return "http", strings.ToLower(host), ""
	}

	// Resolve FQDN from validated proxy headers (trusted peers only), then a
	// validated request host constrained by DOMAIN when it is configured.
	if trusted {
		if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
			proxyHost, port = splitValidatedHost(strings.TrimSpace(strings.SplitN(xfh, ",", 2)[0]))
		} else if v := r.Header.Get("X-Real-Host"); v != "" {
			proxyHost, port = splitValidatedHost(strings.TrimSpace(v))
		} else if v := r.Header.Get("X-Original-Host"); v != "" {
			proxyHost, port = splitValidatedHost(strings.TrimSpace(v))
		}
		fqdn = proxyHost
	}
	if fqdn == "" {
		if host, hostPort := splitValidatedHost(r.Host); host != "" && s.isOwnRequestHost(host, domains) {
			fqdn, port = host, hostPort
		}
	}
	if fqdn == "" {
		fqdn = runtimeinfo.GetFQDN()
	}

	// Resolve proto from proxy headers (trusted peers only) or TLS config.
	if trusted {
		if v := r.Header.Get("X-Forwarded-Proto"); v != "" {
			proto = validatedScheme(strings.SplitN(v, ",", 2)[0])
		}
		if proto == "" {
			switch strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl"))) {
			case "on":
				proto = "https"
			case "off":
				proto = "http"
			}
		}
		if proto == "" {
			switch strings.ToLower(strings.TrimSpace(r.Header.Get("Front-End-Https"))) {
			case "on":
				proto = "https"
			case "off":
				proto = "http"
			}
		}
		if proto == "" {
			proto = validatedScheme(r.Header.Get("X-Url-Scheme"))
		}
	}
	if proto == "" {
		if host, _ := splitValidatedHost(r.Host); host != "" && s.urlLearning != nil {
			if learnedScheme, ok := s.urlLearning.learnedHost(host); ok {
				proto = learnedScheme
			}
		}
	}
	if proto == "" {
		if r.TLS != nil || s.config.TLS.Enabled {
			proto = "https"
		} else {
			proto = "http"
		}
	}
	// Resolve port from trusted proxy metadata, then Host, then the listener.
	if trusted {
		if v := r.Header.Get("X-Forwarded-Port"); v != "" {
			v = strings.TrimSpace(strings.SplitN(v, ",", 2)[0])
			if validatedPort(v) {
				port = v
			}
		}
		if port == "" {
			v := strings.TrimSpace(strings.SplitN(r.Header.Get("X-Real-Port"), ",", 2)[0])
			if validatedPort(v) {
				port = v
			}
		}
	}
	if port == "" && s.config.Port > 0 {
		port = strconv.Itoa(s.config.Port)
	}
	// Strip standard ports — never include :80 or :443 in generated URLs.
	if port == "80" || port == "443" {
		port = ""
	}
	if trusted && proxyHost != "" {
		s.observeProxyURL(proxyHost, port, proto, domains)
	}
	return proto, fqdn, port
}

func requestPeerIP(r *http.Request) string {
	if peer, ok := r.Context().Value(originalPeerContextKey{}).(string); ok && net.ParseIP(peer) != nil {
		return peer
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return strings.Trim(r.RemoteAddr, "[]")
}

func (s *Server) isTrustedRequestPeer(peerIP string) bool {
	if isTrustedPeer(peerIP, s.config.TrustedProxies.Additional) {
		return true
	}
	listenIP := net.ParseIP(strings.Trim(s.config.Address, "[]"))
	peer := net.ParseIP(peerIP)
	if listenIP == nil || peer == nil {
		return false
	}
	if listenIP.To4() != nil && peer.To4() != nil {
		mask := net.CIDRMask(24, 32)
		return listenIP.To4().Mask(mask).Equal(peer.To4().Mask(mask))
	}
	if listenIP.To4() == nil && peer.To4() == nil {
		mask := net.CIDRMask(64, 128)
		return listenIP.Mask(mask).Equal(peer.Mask(mask))
	}
	return false
}

type originalPeerContextKey struct{}

func preserveOriginalPeer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer := r.RemoteAddr
		if host, _, err := net.SplitHostPort(peer); err == nil {
			peer = host
		}
		r = r.WithContext(context.WithValue(r.Context(), originalPeerContextKey{}, peer))
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isOwnRequestHost(host string, domains []string) bool {
	if len(domains) > 1 && allowedRequestHost(host, domains) {
		return true
	}
	if len(domains) == 1 && strings.EqualFold(host, strings.TrimSuffix(strings.TrimSpace(domains[0]), ".")) {
		return true
	}
	if s.urlLearning == nil {
		return false
	}
	if _, ok := s.urlLearning.learnedHost(host); ok {
		return true
	}
	if len(domains) > 0 {
		return false
	}
	if strings.EqualFold(host, runtimeinfo.GetFQDN()) {
		return true
	}
	if hostname, err := os.Hostname(); err == nil && strings.EqualFold(strings.TrimSuffix(hostname, "."), host) {
		return true
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			ip, _, err := net.ParseCIDR(addr.String())
			if err == nil && strings.EqualFold(ip.String(), host) {
				return true
			}
		}
	}
	return false
}

func splitValidatedHost(value string) (string, string) {
	value = strings.TrimSpace(value)
	host, port := value, ""
	if strings.Contains(value, ":") {
		if h, p, err := net.SplitHostPort(value); err == nil {
			if !validatedPort(p) {
				return "", ""
			}
			host, port = h, p
		} else {
			return "", ""
		}
	}
	if !validURLHostname(host) {
		return "", ""
	}
	return strings.ToLower(strings.TrimSuffix(host, ".")), port
}

func validatedScheme(value string) string {
	scheme := strings.ToLower(strings.TrimSpace(strings.SplitN(value, ",", 2)[0]))
	if scheme == "http" || scheme == "https" {
		return scheme
	}
	return ""
}

func validatedPort(value string) bool {
	port, err := strconv.Atoi(strings.TrimSpace(value))
	return err == nil && port > 0 && port <= 65535
}

func validURLHostname(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || len(host) > 253 || net.ParseIP(host) != nil || strings.ContainsAny(host, "/\\@?#[]%") {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func allowedRequestHost(host string, domains []string) bool {
	if len(domains) == 0 {
		return true
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	commonBase := ""
	sameBase := true
	for _, domain := range domains {
		domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		if !validURLHostname(domain) {
			sameBase = false
			continue
		}
		if host == domain {
			return true
		}
		base, err := publicsuffix.EffectiveTLDPlusOne(domain)
		if err != nil {
			sameBase = false
			continue
		}
		if commonBase == "" {
			commonBase = base
		} else if commonBase != base {
			sameBase = false
		}
	}
	if !sameBase || commonBase == "" || host == commonBase {
		return false
	}
	return strings.HasSuffix(host, "."+commonBase)
}

// BuildURL constructs a full absolute URL for the given path.
// :80 and :443 are never included per AI.md PART 12.
func (s *Server) BuildURL(r *http.Request, urlPath string) string {
	proto, fqdn, port := s.GetURLVars(r)
	urlPath = s.withBaseURL(r, urlPath)
	if fqdn == "" {
		return urlPath
	}
	if port == "" {
		return fmt.Sprintf("%s://%s%s", proto, fqdn, urlPath)
	}
	return fmt.Sprintf("%s://%s:%s%s", proto, fqdn, port, urlPath)
}

func (s *Server) BuildAbsoluteURL(r *http.Request, urlPath string) (string, bool) {
	proto, host, port := s.GetURLVars(r)
	if host == "" {
		return "", false
	}
	urlPath = s.withBaseURL(r, urlPath)
	if port == "" {
		return fmt.Sprintf("%s://%s%s", proto, host, urlPath), true
	}
	return fmt.Sprintf("%s://%s:%s%s", proto, host, port, urlPath), true
}

// BuildStartupURL resolves an absolute URL without request-only headers or Host data.
func BuildStartupURL(cfg *config.ServerConfig, urlPath string) (string, bool) {
	urls := BuildStartupURLs(cfg, urlPath)
	if len(urls) == 0 {
		return "", false
	}
	if cfg.TLS.Enabled {
		for _, candidate := range urls {
			if strings.HasPrefix(candidate, "https://") {
				return candidate, true
			}
		}
	}
	return urls[0], true
}

// BuildStartupURLs returns every configured clearnet listener URL without a request.
func BuildStartupURLs(cfg *config.ServerConfig, urlPath string) []string {
	if cfg == nil {
		return nil
	}
	fqdn := strings.TrimSpace(runtimeinfo.GetFQDN())
	if fqdn == "" {
		return nil
	}
	if net.ParseIP(strings.Trim(fqdn, "[]")) != nil && strings.Contains(fqdn, ":") && !strings.HasPrefix(fqdn, "[") {
		fqdn = "[" + fqdn + "]"
	}
	pathPrefix := normalizeBaseURL(cfg.BaseURL)
	urlPath = "/" + strings.TrimLeft(strings.TrimSpace(urlPath), "/")
	if urlPath == "/" {
		urlPath = ""
	}
	urlPath = pathPrefix + urlPath
	endpoints := []struct {
		port   int
		scheme string
	}{{cfg.HTTPPort, "http"}, {cfg.HTTPSPort, "https"}}
	urls := make([]string, 0, len(endpoints))
	for _, endpoint := range endpoints {
		if endpoint.port == 0 {
			continue
		}
		origin := endpoint.scheme + "://" + fqdn
		if endpoint.scheme == "http" && endpoint.port != 80 || endpoint.scheme == "https" && endpoint.port != 443 {
			origin += ":" + strconv.Itoa(endpoint.port)
		}
		urls = append(urls, origin+urlPath)
	}
	if len(urls) == 0 && cfg.Port > 0 {
		scheme := "http"
		if cfg.TLS.Enabled {
			scheme = "https"
		}
		origin := scheme + "://" + fqdn
		if scheme == "http" && cfg.Port != 80 || scheme == "https" && cfg.Port != 443 {
			origin += ":" + strconv.Itoa(cfg.Port)
		}
		urls = append(urls, origin+urlPath)
	}
	return urls
}

// GetBaseURL resolves the request's trusted reverse-proxy prefix before the
// configured prefix, following AI.md PART 12.
func (s *Server) GetBaseURL(r *http.Request) string {
	peerHost := requestPeerIP(r)
	if s.isTrustedRequestPeer(peerHost) {
		for _, header := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
			if value := strings.TrimSpace(strings.SplitN(r.Header.Get(header), ",", 2)[0]); value != "" {
				return normalizeBaseURL(value)
			}
		}
	}
	return normalizeBaseURL(s.config.BaseURL)
}

func normalizeBaseURL(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == "/" {
		return ""
	}
	if !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "?#\\") {
		return ""
	}
	clean := path.Clean(value)
	if clean == "." || clean == "/" {
		return ""
	}
	return "/" + strings.Trim(clean, "/")
}

func (s *Server) withBaseURL(r *http.Request, urlPath string) string {
	base := s.GetBaseURL(r)
	if base == "" {
		return "/" + strings.TrimLeft(urlPath, "/")
	}
	return base + "/" + strings.TrimLeft(urlPath, "/")
}

func (s *Server) baseURLRouter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := s.GetBaseURL(r)
		if base != "" && (r.URL.Path == base || strings.HasPrefix(r.URL.Path, base+"/")) {
			request := r.Clone(r.Context())
			urlCopy := *r.URL
			urlCopy.Path = strings.TrimPrefix(urlCopy.Path, base)
			if urlCopy.Path == "" {
				urlCopy.Path = "/"
			}
			request.URL = &urlCopy
			next.ServeHTTP(w, request)
			return
		}
		if base != "" && s.config.BaseURL != "" && s.config.BaseURL != "/" && r.URL.Path != base && !strings.HasPrefix(r.URL.Path, base+"/") {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
