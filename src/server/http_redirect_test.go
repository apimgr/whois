package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/whois/src/config"
)

type redirectTestTor struct{ address string }

func (t redirectTestTor) OnionAddress() string          { return t.address }
func (redirectTestTor) OutboundEnabled() bool           { return false }
func (redirectTestTor) GetHTTPClient(bool) *http.Client { return nil }
func (redirectTestTor) Health(context.Context) error    { return nil }
func (redirectTestTor) Serve(http.Handler, time.Duration, time.Duration, time.Duration) error {
	return nil
}
func (redirectTestTor) Close() error { return nil }

func TestHTTPRedirectUses308AndValidatedHost(t *testing.T) {
	s := &Server{config: &config.ServerConfig{
		FQDN: "whois.example", Port: 8080, HTTPSPort: 8443,
	}}
	handler := s.httpRedirectHandler(http.NotFoundHandler())
	request := httptest.NewRequest(http.MethodPost, "http://forged.example/whois?q=example.com", nil)
	request.RemoteAddr = "198.51.100.8:49200"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusPermanentRedirect {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusPermanentRedirect)
	}
	if location := response.Header().Get("Location"); location != "https://whois.example:8443/whois?q=example.com" {
		t.Fatalf("Location = %q", location)
	}
}

func TestHTTPRedirectOmitsStandardHTTPSPort(t *testing.T) {
	s := &Server{config: &config.ServerConfig{FQDN: "whois.example", HTTPSPort: 443}}
	request := httptest.NewRequest(http.MethodGet, "http://whois.example/server/healthz", nil)
	request.RemoteAddr = "198.51.100.8:49200"
	response := httptest.NewRecorder()
	s.httpRedirectHandler(http.NotFoundHandler()).ServeHTTP(response, request)
	if location := response.Header().Get("Location"); location != "https://whois.example/server/healthz" {
		t.Fatalf("Location = %q", location)
	}
}

func TestHTTPRedirectServesACMEAndLoopbackRequests(t *testing.T) {
	s := &Server{config: &config.ServerConfig{FQDN: "whois.example", HTTPSPort: 443}}
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for _, test := range []struct {
		name       string
		path       string
		remoteAddr string
	}{
		{name: "ACME challenge", path: "/.well-known/acme-challenge/token", remoteAddr: "198.51.100.8:49200"},
		{name: "loopback peer", path: "/server/healthz", remoteAddr: "127.0.0.1:49200"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://whois.example"+test.path, nil)
			request.RemoteAddr = test.remoteAddr
			response := httptest.NewRecorder()
			s.httpRedirectHandler(app).ServeHTTP(response, request)
			if response.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d", response.Code, http.StatusNoContent)
			}
		})
	}
}

func TestHTTPRedirectPreservesActiveOverlayRequestsWithoutHTTPSHeaders(t *testing.T) {
	s := &Server{config: &config.ServerConfig{FQDN: "whois.example", HTTPSPort: 443, TLS: config.TLSConfig{Enabled: true}}}
	s.torMu.Lock()
	s.torService = redirectTestTor{address: "abc123.onion"}
	s.torMu.Unlock()
	app := SecurityHeadersMiddleware("whois.example", "v1", true, false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "http://abc123.onion/server/healthz", nil)
	request.RemoteAddr = "198.51.100.8:49200"
	response := httptest.NewRecorder()
	s.httpRedirectHandler(app).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNoContent)
	}
	if response.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("overlay response has HSTS: %q", response.Header().Get("Strict-Transport-Security"))
	}
	if strings.Contains(response.Header().Get("Content-Security-Policy"), "upgrade-insecure-requests") {
		t.Fatal("overlay CSP upgrades HTTP requests")
	}
}

func TestSecurityHeadersSuppressHTTPSUpgradeForI2PRequests(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://whois.b32.i2p/", nil)
	request = request.WithContext(context.WithValue(request.Context(), i2pRequestContextKey{}, true))
	response := httptest.NewRecorder()
	SecurityHeadersMiddleware("whois.example", "v1", true, false)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(response, request)
	if response.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("I2P response has HSTS: %q", response.Header().Get("Strict-Transport-Security"))
	}
	if strings.Contains(response.Header().Get("Content-Security-Policy"), "upgrade-insecure-requests") {
		t.Fatal("I2P CSP upgrades HTTP requests")
	}
}

func TestSecurityHeadersUpgradeOnlyEffectiveHTTPSRequests(t *testing.T) {
	handler := securityHeadersMiddleware("whois.example", "v1", true, false, []string{"192.0.2.0/24"}, "")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for _, test := range []struct {
		name        string
		url         string
		remoteAddr  string
		forwarded   string
		wantUpgrade bool
	}{
		{name: "plain HTTP", url: "http://whois.example/", remoteAddr: "198.51.100.8:49200", wantUpgrade: false},
		{name: "HTTPS", url: "https://whois.example/", remoteAddr: "198.51.100.8:49200", wantUpgrade: true},
		{name: "trusted proxy HTTPS", url: "http://whois.example/", remoteAddr: "192.0.2.8:49200", forwarded: "https", wantUpgrade: true},
		{name: "untrusted forwarded HTTPS", url: "http://whois.example/", remoteAddr: "198.51.100.8:49200", forwarded: "https", wantUpgrade: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.url, nil)
			request.RemoteAddr = test.remoteAddr
			if test.forwarded != "" {
				request.Header.Set("X-Forwarded-Proto", test.forwarded)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			gotUpgrade := strings.Contains(response.Header().Get("Content-Security-Policy"), "upgrade-insecure-requests")
			if gotUpgrade != test.wantUpgrade {
				t.Fatalf("upgrade-insecure-requests = %t, want %t", gotUpgrade, test.wantUpgrade)
			}
		})
	}
}
