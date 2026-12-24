package server

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCSRFTokenUsesHMACSecretAndGraceKey(t *testing.T) {
	s := newTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/contact", nil)
	response := httptest.NewRecorder()
	token := s.csrfToken(response, request)
	if token == "" || !s.validCSRFToken(request.Context(), token) {
		t.Fatal("issued CSRF token did not validate")
	}
	if s.validCSRFToken(request.Context(), token+"x") {
		t.Fatal("tampered CSRF token was accepted")
	}
	if err := s.database.Write(request.Context(), func(tx *sql.Tx) error {
		return rotateCSRFSecretTx(request.Context(), tx)
	}); err != nil {
		t.Fatal(err)
	}
	if !s.validCSRFToken(request.Context(), token) {
		t.Fatal("previous CSRF secret did not validate within grace")
	}
	request.AddCookie(response.Result().Cookies()[0])
	if got := s.csrfToken(httptest.NewRecorder(), request); got != token {
		t.Fatal("valid grace-period CSRF token was not preserved")
	}
}

func TestRequireCSRFRejectsMissingBrowserToken(t *testing.T) {
	s := newTestServer(t)
	handler := s.requireCSRF(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("POST without a CSRF token = %d, want %d", response.Code, http.StatusForbidden)
	}
}

func TestCSRFRequiredExcludesAPIPaths(t *testing.T) {
	s := newTestServer(t)
	for _, path := range []string{"/api", "/api/healthz", "/api/v1/server/preferences"} {
		request := httptest.NewRequest(http.MethodPost, path, nil)
		if s.csrfRequired(request) {
			t.Errorf("POST %s requires frontend CSRF validation", path)
		}
	}
}
