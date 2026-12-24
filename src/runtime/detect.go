package runtime

import (
	"log"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
)

var domainEntryLogs sync.Map

// interfaceAddrsFunc is the network interface listing implementation.
// Tests may replace this variable to inject synthetic addresses.
var interfaceAddrsFunc = net.InterfaceAddrs

// RuntimeInfo holds detected runtime information
type RuntimeInfo struct {
	// Host information
	Hostname string
	FQDN     string

	// Resources
	CPUCores int
	// Memory will be implemented with OS-specific code

	// Network
	PrimaryIPv4 string
	PrimaryIPv6 string
}

// Detect gathers runtime information
func Detect() *RuntimeInfo {
	info := &RuntimeInfo{
		CPUCores: runtime.NumCPU(),
	}

	// Hostname detection
	if hostname, err := os.Hostname(); err == nil {
		info.Hostname = hostname
	}

	// FQDN detection
	info.FQDN = GetFQDN()

	// Network detection
	info.PrimaryIPv4 = getGlobalIPv4()
	info.PrimaryIPv6 = getGlobalIPv6()

	return info
}

// GetFQDN returns the fully qualified domain name
func GetFQDN() string {
	// DOMAIN is the explicit public host override; invalid values are skipped.
	if domains := GetAllDomains(); len(domains) > 0 {
		for _, domain := range domains {
			if validPublicHost(domain) {
				return strings.ToLower(strings.TrimSuffix(domain, "."))
			}
		}
	}

	// 2. os.Hostname() - cross-platform (Linux, macOS, Windows, BSD)
	if hostname, err := os.Hostname(); err == nil && validPublicHost(hostname) {
		if !isLoopback(hostname) {
			return strings.ToLower(strings.TrimSuffix(hostname, "."))
		}
	}

	// 3. $HOSTNAME env var (skip loopback)
	if hostname := os.Getenv("HOSTNAME"); validPublicHost(hostname) {
		if !isLoopback(hostname) {
			return strings.ToLower(strings.TrimSuffix(hostname, "."))
		}
	}

	// 4. Global IPv6 (preferred for modern networks)
	if ipv6 := getGlobalIPv6(); ipv6 != "" {
		return ipv6
	}

	// 5. Global IPv4
	if ipv4 := getGlobalIPv4(); ipv4 != "" {
		return ipv4
	}

	return ""
}

func validPublicHost(host string) bool {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" || strings.ContainsAny(host, ":/@?#[]") {
		return false
	}
	if net.ParseIP(host) != nil {
		return false
	}
	if strings.HasSuffix(strings.ToLower(host), ".onion") || strings.HasSuffix(strings.ToLower(host), ".i2p") || strings.HasSuffix(strings.ToLower(host), ".exit") {
		return false
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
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

// isLoopback checks if host is a loopback address
func isLoopback(host string) bool {
	lower := strings.ToLower(host)
	if lower == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// getGlobalIPv6 returns first public IPv6 address
// Excludes: loopback (::1), link-local (fe80::/10), unique local (fc00::/7)
func getGlobalIPv6() string {
	addrs, err := interfaceAddrsFunc()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			ip := ipnet.IP
			// Must be IPv6 (not IPv4), globally routable, and not private
			if ip.To4() == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return ip.String()
			}
		}
	}
	return ""
}

// getGlobalIPv4 returns first public IPv4 address
// Excludes: loopback (127.0.0.0/8), private (10/8, 172.16/12, 192.168/16), link-local (169.254/16)
func getGlobalIPv4() string {
	addrs, err := interfaceAddrsFunc()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			ip := ipnet.IP
			// Must be IPv4, globally routable, and not private
			// Note: IsGlobalUnicast() alone is NOT enough for IPv4 (returns true for private)
			if ip4 := ip.To4(); ip4 != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return ip4.String()
			}
		}
	}
	return ""
}

// IsPublicIP checks if an IP is publicly routable (not private, loopback, or link-local)
func IsPublicIP(ip net.IP) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}

// NormalizeDomainEntry returns an HTTP(S) domain entry as a bare host name.
func NormalizeDomainEntry(entry string) string {
	value := strings.TrimSpace(entry)
	if i := strings.Index(value, "://"); i >= 0 {
		scheme := strings.ToLower(value[:i])
		if scheme != "http" && scheme != "https" {
			return ""
		}
		value = value[i+3:]
	}
	if i := strings.IndexAny(value, "/?#"); i >= 0 {
		value = value[:i]
	}
	if strings.Contains(value, "@") {
		return ""
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return strings.TrimSuffix(strings.ToLower(value), ".")
}

// GetAllDomains returns normalized, unique DOMAIN entries for every consumer.
func GetAllDomains() []string {
	domain := os.Getenv("DOMAIN")
	if domain == "" {
		return nil
	}
	parts := strings.Split(domain, ",")
	domains := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		original := strings.TrimSpace(p)
		if original == "" {
			continue
		}
		host := NormalizeDomainEntry(original)
		if host == "" || !validPublicHost(host) {
			if _, loaded := domainEntryLogs.LoadOrStore("invalid:"+original, struct{}{}); !loaded {
				log.Printf("WARN: invalid DOMAIN entry ignored")
			}
			continue
		}
		if host != original {
			if _, loaded := domainEntryLogs.LoadOrStore("normalized:"+original, struct{}{}); !loaded {
				log.Printf("INFO: DOMAIN entry normalized: %q", host)
			}
		}
		if _, exists := seen[host]; !exists {
			seen[host] = struct{}{}
			domains = append(domains, host)
		}
	}
	if len(domains) == 0 {
		return nil
	}
	return domains
}
