package serveraddr

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckRequiresThisProjectsDiscoveryDocument(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/prefix/api/autodiscover" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Errorf("Accept header = %q, want application/json", got)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"caswhois"}}`))
	}))
	defer server.Close()

	got, err := Check(context.Background(), server.URL+"/prefix/")
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if want := server.URL + "/prefix"; got != want {
		t.Fatalf("Check() = %q, want %q", got, want)
	}
}

func TestCheckRejectsOtherAndMalformedServers(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"other"}}`))
	}))
	defer server.Close()
	for _, candidate := range []string{server.URL, "github.com/caswhois"} {
		if _, err := Check(context.Background(), candidate); err == nil {
			t.Errorf("Check(%q) unexpectedly succeeded", candidate)
		}
	}
}

func TestResolveSkipsInvalidConfiguredCandidates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"caswhois"}}`))
	}))
	defer server.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"other"}}`))
	}))
	defer other.Close()
	got, tried, err := Resolve(context.Background(), []Candidate{
		{URL: other.URL, Source: "config"},
		{URL: server.URL, Source: "OfficialSite"},
	})
	if err != nil || got != server.URL || len(tried) != 2 {
		t.Fatalf("Resolve() = %q, %v, %v", got, tried, err)
	}
}
