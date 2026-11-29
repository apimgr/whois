package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/apimgr/whois/src/config"
	"github.com/apimgr/whois/src/metrics"
)

func TestMetricsServicesRequireIndependentTokens(t *testing.T) {
	s := newTestServer(t)
	s.metrics = metrics.New("caswhois_metrics_auth_test", metrics.MetricsConfig{Enabled: true})
	s.config.Metrics.Enabled = true
	s.config.Metrics.Root.Enabled = true
	s.config.Metrics.Auth.Tokens = config.MetricsTokens{
		Prometheus: "prom-token", Grafana: "grafana-token", Loki: "loki-token",
	}
	handler := s.setupRoutes()

	for _, tc := range []struct {
		path, token, contentType string
	}{
		{"/server/metrics", "prom-token", "text/plain"},
		{"/server/metrics/prometheus", "prom-token", "text/plain"},
		{"/server/metrics/grafana", "grafana-token", "application/json"},
		{"/server/metrics/loki", "loki-token", "application/json"},
		{"/metrics", "prom-token", "text/plain"},
		{"/api/v1/server/metrics", "prom-token", "text/plain"},
		{"/api/metrics", "prom-token", "text/plain"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			unauthorized := httptest.NewRecorder()
			handler.ServeHTTP(unauthorized, req)
			if unauthorized.Code != http.StatusUnauthorized {
				t.Fatalf("unauthenticated GET %s status = %d, want 401", tc.path, unauthorized.Code)
			}

			req = httptest.NewRequest(http.MethodGet, tc.path+"?token="+tc.token, nil)
			queryToken := httptest.NewRecorder()
			handler.ServeHTTP(queryToken, req)
			if queryToken.Code != http.StatusUnauthorized {
				t.Fatalf("query-token GET %s status = %d, want 401", tc.path, queryToken.Code)
			}

			req = httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.Header.Set("Authorization", "Bearer "+tc.token)
			authorized := httptest.NewRecorder()
			handler.ServeHTTP(authorized, req)
			if authorized.Code != http.StatusOK {
				t.Fatalf("authorized GET %s status = %d: %s", tc.path, authorized.Code, authorized.Body.String())
			}
			if got := authorized.Header().Get("Content-Type"); len(got) < len(tc.contentType) || got[:len(tc.contentType)] != tc.contentType {
				t.Errorf("GET %s content type = %q, want prefix %q", tc.path, got, tc.contentType)
			}
			if tc.path == "/server/metrics/grafana" {
				var dashboard map[string]any
				if err := json.Unmarshal(authorized.Body.Bytes(), &dashboard); err != nil {
					t.Fatalf("decode Grafana dashboard: %v", err)
				}
				if dashboard["dashboard"] == nil {
					t.Error("Grafana response has no dashboard model")
				}
			}
		})
	}
}

func TestLegacyCLIBinaryRouteRequiresAuthWhenConfigured(t *testing.T) {
	s := newTestServer(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "caswhois-cli-linux-amd64"), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.config.CLI.BinaryDownload.Dir = dir
	s.config.CLI.BinaryDownload.RequireAuth = true
	s.config.ServerToken = "adm_test-operator-token"
	handler := s.setupRoutes()

	request := httptest.NewRequest(http.MethodGet, "/cli/binaries/caswhois-cli-linux-amd64", nil)
	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, request)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated legacy download status = %d, want 401", unauthorized.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/cli/binaries/caswhois-cli-linux-amd64", nil)
	request.Header.Set("Authorization", "Bearer "+s.config.ServerToken)
	authorized := httptest.NewRecorder()
	handler.ServeHTTP(authorized, request)
	if authorized.Code != http.StatusOK {
		t.Fatalf("authenticated legacy download status = %d, want 200: %s", authorized.Code, authorized.Body.String())
	}
}

func TestMetricsFirewalledSettingSkipsAllServiceTokens(t *testing.T) {
	s := newTestServer(t)
	s.config.Metrics.Auth.AllowUnauthenticated = true
	for _, service := range []string{"prometheus", "grafana", "loki"} {
		recorder := httptest.NewRecorder()
		s.handleMetricsService(service).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/server/metrics/"+service, nil))
		if recorder.Code != http.StatusOK {
			t.Errorf("service %s status = %d, want 200", service, recorder.Code)
		}
	}
}
