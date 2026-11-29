package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandleBrowserReportResponseRules(t *testing.T) {
	s := newTestServer(t)
	s.rateLimitHMACKey = []byte("report-rate-limit-test-key")
	tests := []struct {
		name, mediaType, body string
		status                int
	}{
		{"csp malformed", "application/csp-report", "{", http.StatusNoContent},
		{"default malformed", "application/reports+json", "{", http.StatusNoContent},
		{"unsupported", "application/json", "{}", http.StatusUnsupportedMediaType},
		{"unknown", "application/json", "{}", http.StatusNotFound},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := s.config.APIBasePath() + "/server/reports/" + test.name
			if strings.HasPrefix(test.name, "csp") {
				path = s.config.APIBasePath() + "/server/reports/csp"
			} else if strings.HasPrefix(test.name, "default") {
				path = s.config.APIBasePath() + "/server/reports/default"
			} else if test.name == "unsupported" {
				path = s.config.APIBasePath() + "/server/reports/nel"
			}
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(test.body))
			req.Header.Set("Content-Type", test.mediaType)
			rr := httptest.NewRecorder()
			s.handleBrowserReport(rr, req)
			if rr.Code != test.status {
				t.Fatalf("status = %d, want %d; body=%q", rr.Code, test.status, rr.Body.String())
			}
			if test.status == http.StatusNoContent && rr.Body.Len() != 0 {
				t.Fatalf("204 response body = %q, want empty", rr.Body.String())
			}
		})
	}
}

func TestHandleBrowserReportLimitsSharedAcrossRoutes(t *testing.T) {
	s := newTestServer(t)
	s.rateLimitHMACKey = []byte("report-rate-limit-test-key")
	for i := 0; i < 10; i++ {
		name, media := "csp", "application/csp-report"
		if i%2 == 1 {
			name, media = "default", "application/reports+json"
		}
		req := httptest.NewRequest(http.MethodPost, s.config.APIBasePath()+"/server/reports/"+name, strings.NewReader("{}"))
		req.RemoteAddr = "192.0.2.9:1234"
		req.Header.Set("Content-Type", media)
		rr := httptest.NewRecorder()
		s.handleBrowserReport(rr, req)
		if rr.Code != http.StatusNoContent {
			t.Fatalf("request %d status = %d, want 204", i+1, rr.Code)
		}
	}
	req := httptest.NewRequest(http.MethodPost, s.config.APIBasePath()+"/server/reports/nel", strings.NewReader("[]"))
	req.RemoteAddr = "192.0.2.9:1234"
	req.Header.Set("Content-Type", "application/reports+json")
	rr := httptest.NewRecorder()
	s.handleBrowserReport(rr, req)
	if rr.Code != http.StatusTooManyRequests || rr.Body.Len() != 0 || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("rate limit response = %d %q headers=%v, want empty 429 with Retry-After", rr.Code, rr.Body.String(), rr.Header())
	}
}
