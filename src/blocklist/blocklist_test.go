package blocklist

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUpdateAtomicallyReplacesAndValidatesSourceData(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.44\n"))
	}))
	defer server.Close()
	dir := t.TempDir()
	m, err := New(dir, []Source{{ID: "corp", Type: "ip", URL: server.URL, Format: "plain", Enabled: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.sources[BuiltInID].source.Enabled = false
	m.client = server.Client()
	if err := m.Update(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if !m.IsBlockedIP(net.ParseIP("203.0.113.44")) {
		t.Fatal("successful update did not load downloaded IP")
	}
	if _, err := os.Stat(filepath.Join(dir, "corp.last_updated")); err != nil {
		t.Fatalf("freshness marker missing after successful update: %v", err)
	}
	if m.HealthStatus("corp", time.Now()) != "ok" {
		t.Fatal("updated source should be healthy")
	}
	if err := m.Update(context.Background(), false); err != nil {
		t.Fatalf("recent successful update should be throttled: %v", err)
	}
}

func TestFailedUpdatePreservesLastGoodSource(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	dir := t.TempDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "corp.txt"), []byte("203.0.113.77\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UTC().Format(time.RFC3339)
	if err := os.WriteFile(filepath.Join(dir, "corp.last_updated"), []byte(stamp), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := New(dir, []Source{{ID: "corp", Type: "ip", URL: server.URL, Format: "plain", Enabled: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.sources[BuiltInID].source.Enabled = false
	m.client = server.Client()
	if err := m.Update(context.Background(), true); err == nil {
		t.Fatal("failed source response did not fail the update")
	}
	if !m.IsBlockedIP(net.ParseIP("203.0.113.77")) {
		t.Fatal("failed update discarded the last good rules")
	}
	if m.HealthStatus("corp", time.Now()) != "degraded" {
		t.Fatal("source with a failed update should be degraded")
	}
	m.SetAutoUpdate(false)
	if err := m.Update(context.Background(), false); err != nil {
		t.Fatalf("disabled automatic refresh returned an error: %v", err)
	}
	if len(m.IDs()) != 2 || len(m.Freshness()) != 2 || m.Summary().TotalRules != 1 {
		t.Fatal("source inventory, freshness, or summary lost the retained rules")
	}
}

func TestNewLoadsValidatedSourcesAndReportsHealth(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "corp.txt"), []byte("203.0.113.9\n"), 0600); err != nil {
		t.Fatal(err)
	}
	updated := time.Now().UTC().Format(time.RFC3339)
	if err := os.WriteFile(filepath.Join(dir, "corp.last_updated"), []byte(updated), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := New(dir, []Source{{ID: "corp", Type: "ip", URL: "https://example.test/list", Enabled: true}}, []string{"198.51.100.1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := m.HealthStatus("corp", time.Now()); got != "ok" {
		t.Fatalf("health status = %q, want ok", got)
	}
	if !m.IsBlockedIP(net.ParseIP("203.0.113.9")) {
		t.Fatal("loaded source did not block its address")
	}
	if m.IsBlockedIP(net.ParseIP("198.51.100.1")) {
		t.Fatal("trusted address was blocked")
	}
	if got := m.Summary().TotalRules; got != 1 {
		t.Fatalf("summary rule count = %d, want 1", got)
	}
	if got := m.HealthStatus("missing", time.Now()); got != "degraded" {
		t.Fatalf("missing source health = %q, want degraded", got)
	}
}

func TestParseFiltersUnsafeNetworksAndNormalizesDomains(t *testing.T) {
	m := &Manager{}
	ipItems, skipped, err := m.parse(Source{Type: "ip", Format: "plain"}, []byte("# comment\n10.1.2.3\n203.0.113.7\ninvalid\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ipItems) != 1 || skipped != 2 || !ipItems[0].network.Contains(net.ParseIP("203.0.113.7")) {
		t.Fatalf("IP parse = %#v, skipped %d", ipItems, skipped)
	}
	domainItems, skipped, err := m.parse(Source{Type: "domain", Format: "plain"}, []byte("EXAMPLE.COM\n*.example.net\n*.com\nbad_domain\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(domainItems) != 2 || skipped != 2 {
		t.Fatalf("domain parse returned %d entries and skipped %d, want 2 and 2", len(domainItems), skipped)
	}
	m.sources = map[string]*sourceState{"domains": {source: Source{Type: "domain", Enabled: true}, items: domainItems}}
	if m.BlockedDomainSource("example.com") != "domains" || m.BlockedDomainSource("a.example.net") != "domains" || m.IsBlockedDomain("example.org") {
		t.Fatal("domain matching did not honor exact and wildcard rules")
	}
}

func TestNewRejectsInvalidAndDuplicateSources(t *testing.T) {
	for _, sources := range [][]Source{
		{{ID: "Bad ID", Type: "ip", URL: "https://example.test", Enabled: true}},
		{{ID: "same", Type: "ip", URL: "https://example.test", Enabled: true}, {ID: "same", Type: "ip", URL: "https://example.test", Enabled: true}},
		{{ID: "plain", Type: "domain", URL: "http://example.test", Enabled: true}},
	} {
		if _, err := New(t.TempDir(), sources, nil); err == nil {
			t.Fatalf("New(%#v) succeeded, want validation error", sources)
		}
	}
}
