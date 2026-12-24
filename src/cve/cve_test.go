package cve

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/whois/src/config"
)

type testLogger struct{ warnings []string }

func (l *testLogger) Warnf(f string, a ...any) { l.warnings = append(l.warnings, fmt.Sprintf(f, a...)) }

type testClock struct {
	now   time.Time
	waits []time.Duration
}

func (c *testClock) Now() time.Time { return c.now }
func (c *testClock) Wait(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		c.waits = append(c.waits, d)
		c.now = c.now.Add(d)
		return nil
	}
}

func TestUpdateNVDPaginationAndIncrementalReplace(t *testing.T) {
	var requests int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Query().Get("resultsPerPage") != "2000" {
			t.Errorf("page size=%s", r.URL.Query().Get("resultsPerPage"))
		}
		start := r.URL.Query().Get("startIndex")
		var body string
		if r.URL.Query().Get("lastModStartDate") == "" {
			if start == "0" {
				body = `{"startIndex":0,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-1","published":"2024-01-01T00:00:00.000","lastModified":"2024-01-01T00:00:00.000"}}]}`
			} else {
				body = `{"startIndex":1,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2","published":"2024-01-01T00:00:00Z","lastModified":"2024-01-01T00:00:00+00:00"}}]}`
			}
		} else {
			if start != "0" {
				t.Errorf("incremental start=%s", start)
			}
			body = `{"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-1","published":"2024-01-01T00:00:00.000","lastModified":"2024-02-01T00:00:00.000","description":"updated"}}]}`
		}
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	root := t.TempDir()
	logger := &testLogger{}
	instant := &testClock{now: time.Date(2024, 2, 2, 0, 0, 0, 0, time.UTC)}
	u := New(root, server.Client(), instant, logger)
	if err := u.Update(context.Background(), config.CVEConfig{Source: server.URL}, config.TrivyConfig{}); err != nil {
		t.Fatal(err)
	}
	if requests != 2 {
		t.Fatalf("initial requests=%d", requests)
	}
	instant.now = instant.now.Add(time.Hour)
	if err := u.Update(context.Background(), config.CVEConfig{Source: server.URL}, config.TrivyConfig{}); err != nil {
		t.Fatal(err)
	}
	if requests != 3 {
		t.Fatalf("total requests=%d", requests)
	}
	data, err := os.ReadFile(filepath.Join(root, "security", "cve", "nvd.json"))
	if err != nil {
		t.Fatal(err)
	}
	var records []map[string]any
	if err = json.Unmarshal(data, &records); err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[0]["id"] == nil {
		t.Fatalf("records=%s", data)
	}
}

func TestNVDFailurePreservesPreviousFile(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "security", "cve")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "nvd.json")
	prior := []byte(`[{"id":"CVE-OLD","published":"2024-01-01T00:00:00.000","lastModified":"2024-01-01T00:00:00.000"}]`)
	if err := os.WriteFile(path, prior, 0644); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"startIndex":0,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-NEW","published":"bad","lastModified":"bad"}}]}`))
	}))
	defer server.Close()
	if err := New(root, server.Client(), realClock{}, nil).Update(context.Background(), config.CVEConfig{Source: server.URL}, config.TrivyConfig{}); err == nil {
		t.Fatal("expected non-empty invalid page to fail")
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, prior) {
		t.Fatalf("prior file changed: %s (%v)", got, err)
	}
}

func TestNVDRequestRateLimitsAndRetryableHTTPFailures(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("status") == "403" {
			http.Error(w, "rate limited upstream failure", http.StatusForbidden)
			return
		}
		if r.URL.Query().Get("status") == "429" {
			http.Error(w, "rate limited upstream failure", http.StatusTooManyRequests)
			return
		}
		if r.URL.Query().Get("status") == "500" {
			http.Error(w, "temporary upstream failure", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	clock := &testClock{now: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)}
	u := New(t.TempDir(), server.Client(), clock, nil)
	for i := 0; i < 3; i++ {
		if _, err := u.getNVD(context.Background(), server.URL, ""); err != nil {
			t.Fatal(err)
		}
	}
	if len(clock.waits) != 2 || clock.waits[0] < 6*time.Second || clock.waits[1] < 6*time.Second {
		t.Fatalf("no-key waits=%v", clock.waits)
	}
	clock.waits = nil
	for i := 0; i < 3; i++ {
		if _, err := u.getNVD(context.Background(), server.URL, "secret-test-key"); err != nil {
			t.Fatal(err)
		}
	}
	if len(clock.waits) != 3 || clock.waits[0] < 600*time.Millisecond || clock.waits[1] < 600*time.Millisecond || clock.waits[2] < 600*time.Millisecond {
		t.Fatalf("keyed waits=%v", clock.waits)
	}
	for _, status := range []string{"403", "429", "500"} {
		if _, err := u.getNVD(context.Background(), server.URL+"?status="+status, ""); err == nil {
			t.Fatalf("expected HTTP %s to be returned for scheduler retry", status)
		}
	}
}

func TestSkippedTimestampWarnsAndCommitsValidRecord(t *testing.T) {
	root := t.TempDir()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"startIndex":0,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-BAD","published":"bad","lastModified":"bad"}},{"cve":{"id":"CVE-GOOD","published":"2024-01-01T00:00:00.000","lastModified":"2024-01-01T00:00:00Z"}}]}`))
	}))
	defer srv.Close()
	logger := &testLogger{}
	if err := New(root, srv.Client(), &testClock{now: time.Now()}, logger).Update(context.Background(), config.CVEConfig{Source: srv.URL}, config.TrivyConfig{}); err != nil {
		t.Fatal(err)
	}
	if len(logger.warnings) != 1 {
		t.Fatalf("warnings=%v", logger.warnings)
	}
}

func TestTrivyNextUpdateSkipsPull(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "security", "trivy")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	meta := []byte(`{"NextUpdate":"2030-01-01T00:00:00Z"}`)
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), meta, 0644); err != nil {
		t.Fatal(err)
	}
	u := New(root, nil, &testClock{now: time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC)}, nil)
	if err := u.updateTrivy(context.Background(), config.TrivyConfig{Source: "bad"}); err != nil {
		t.Fatal(err)
	}
}

func TestTrivyOCIExtractAndAtomicPreservation(t *testing.T) {
	archive := new(bytes.Buffer)
	gz := gzip.NewWriter(archive)
	tw := tar.NewWriter(gz)
	for name, data := range map[string][]byte{"trivy.db": []byte("db-data"), "metadata.json": []byte(`{"NextUpdate":"2030-01-01T00:00:00Z"}`)} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/test/db/manifests/2":
			_, _ = w.Write([]byte(`{"layers":[{"mediaType":"application/vnd.aquasec.trivy.db.layer.v1.tar+gzip","digest":"sha256:abc"}]}`))
		case "/v2/test/db/blobs/sha256:abc":
			_, _ = w.Write(archive.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	defer registry.Close()
	root := t.TempDir()
	u := New(root, registry.Client(), realClock{}, nil)
	host := registry.Listener.Addr().String()
	if err := u.updateTrivy(context.Background(), config.TrivyConfig{Source: host + "/test/db:2"}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, "security", "trivy", "trivy.db"))
	if err != nil || string(got) != "db-data" {
		t.Fatalf("db=%q err=%v", got, err)
	}
}

func TestTrivyFailurePreservesPreviousDirectory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "security", "trivy")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	prior := []byte("known-good-db")
	if err := os.WriteFile(filepath.Join(dir, "trivy.db"), prior, 0644); err != nil {
		t.Fatal(err)
	}
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"layers":[]}`))
	}))
	defer registry.Close()
	u := New(root, registry.Client(), realClock{}, nil)
	if err := u.updateTrivy(context.Background(), config.TrivyConfig{Source: registry.Listener.Addr().String() + "/test/db:2"}); err == nil {
		t.Fatal("expected missing layer to fail")
	}
	got, err := os.ReadFile(filepath.Join(dir, "trivy.db"))
	if err != nil || !bytes.Equal(got, prior) {
		t.Fatalf("prior database changed: %q (%v)", got, err)
	}
}

func TestTrivyRegistryBearerAuthentication(t *testing.T) {
	archive := new(bytes.Buffer)
	compressed := gzip.NewWriter(archive)
	tarWriter := tar.NewWriter(compressed)
	for name, data := range map[string][]byte{"trivy.db": []byte("authorized-db"), "metadata.json": []byte(`{"NextUpdate":"2030-01-01T00:00:00Z"}`)} {
		if err := tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = w.Write([]byte(`{"token":"registry-test-token"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer registry-test-token" {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="https://%s/token",service="registry",scope="repository:test/db:pull"`, r.Host))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/test/db/manifests/2":
			_, _ = w.Write([]byte(`{"layers":[{"mediaType":"application/vnd.aquasec.trivy.db.layer.v1.tar+gzip","digest":"sha256:auth"}]}`))
		case "/v2/test/db/blobs/sha256:auth":
			_, _ = w.Write(archive.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	defer registry.Close()
	root := t.TempDir()
	u := New(root, registry.Client(), realClock{}, nil)
	if err := u.updateTrivy(context.Background(), config.TrivyConfig{Source: registry.Listener.Addr().String() + "/test/db:2"}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, "security", "trivy", "trivy.db"))
	if err != nil || string(got) != "authorized-db" {
		t.Fatalf("authenticated database=%q error=%v", got, err)
	}
}

func TestAtomicWriteReplacesAndRetainsNoTemp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "value.json")
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), ".value.json.tmp"), []byte("interrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(path, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "new" {
		t.Fatalf("got=%q err=%v", got, err)
	}
	if _, err = os.Stat(filepath.Join(filepath.Dir(path), ".value.json.tmp")); !os.IsNotExist(err) {
		t.Fatalf("staging file remains: %v", err)
	}
}

func TestAtomicDirRecoversInterruptedReplacement(t *testing.T) {
	for _, tc := range []struct {
		name    string
		current bool
	}{
		{name: "restore prior directory when interrupted before install"},
		{name: "keep installed directory when interrupted before cleanup", current: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			path := filepath.Join(parent, "trivy")
			stage := filepath.Join(parent, ".trivy.new")
			old := filepath.Join(parent, ".trivy.old")
			if err := os.Mkdir(old, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(old, "trivy.db"), []byte("old"), 0644); err != nil {
				t.Fatal(err)
			}
			if tc.current {
				if err := os.Mkdir(path, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path, "trivy.db"), []byte("new"), 0644); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(stage, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(stage, "partial"), []byte("incomplete"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if err := atomicDir(path, map[string][]byte{"trivy.db": []byte("replacement")}, time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(path, "trivy.db"))
			if err != nil || string(got) != "replacement" {
				t.Fatalf("installed database=%q error=%v", got, err)
			}
			for _, leftover := range []string{stage, old} {
				if _, err := os.Lstat(leftover); !os.IsNotExist(err) {
					t.Fatalf("interrupted path remains at %q: %v", leftover, err)
				}
			}
		})
	}
}
