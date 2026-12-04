package server

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"

	runtimeinfo "github.com/apimgr/whois/src/runtime"
)

func (s *Server) httpRedirectHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") || isLoopbackPeer(r.RemoteAddr) {
			next.ServeHTTP(w, r)
			return
		}
		if overlayRequest, ok := s.markOverlayRequest(r); ok {
			next.ServeHTTP(w, overlayRequest)
			return
		}
		host := s.httpRedirectHost(r.Host)
		if host == "" {
			http.Error(w, "Invalid request host", http.StatusBadRequest)
			return
		}
		port := s.httpRedirectPort()
		authority := host
		if port > 0 && port != 443 {
			authority = net.JoinHostPort(host, strconv.Itoa(port))
		}
		http.Redirect(w, r, "https://"+authority+r.URL.RequestURI(), http.StatusPermanentRedirect)
	})
}

func (s *Server) httpRedirectHost(requestHost string) string {
	requestName, _ := splitValidatedHost(requestHost)
	domains := append([]string{s.config.FQDN, s.config.TLS.Domain}, runtimeinfo.GetAllDomains()...)
	for _, domain := range domains {
		domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		if requestName != "" && validURLHostname(domain) && requestName == domain {
			return requestName
		}
	}
	fallback := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.config.FQDN), "."))
	if fallback == "" {
		fallback = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.info.FQDN), "."))
	}
	if validURLHostname(fallback) {
		return fallback
	}
	return ""
}

func (s *Server) httpRedirectPort() int {
	if s.config.HTTPSPort > 0 {
		return s.config.HTTPSPort
	}
	if s.config.Port == 443 {
		return 443
	}
	return s.config.Port
}

func (s *Server) markOverlayRequest(r *http.Request) (*http.Request, bool) {
	if _, ok := torRequestIdentity(r); ok {
		return r, true
	}
	if isI2PRequest(r) {
		return r, true
	}
	host, _ := splitValidatedHost(r.Host)
	if tor := s.currentTor(); tor != nil {
		onion := strings.ToLower(strings.TrimSuffix(tor.OnionAddress(), "."))
		if onion != "" && host == onion {
			ctx := context.WithValue(r.Context(), torRequestContextKey{}, "tor:http")
			return r.WithContext(ctx), true
		}
	}
	if i2p := s.currentI2P(); i2p != nil {
		address := strings.ToLower(strings.TrimSuffix(i2p.Address(), "."))
		if address != "" && host == address {
			ctx := context.WithValue(r.Context(), i2pRequestContextKey{}, true)
			return r.WithContext(ctx), true
		}
	}
	return r, false
}

func isLoopbackPeer(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
