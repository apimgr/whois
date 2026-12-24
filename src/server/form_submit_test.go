package server

import (
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newSubmitTestSession(t *testing.T, s *Server) (string, *http.Cookie) {
	t.Helper()
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	token := s.csrfToken(response, request)
	if token == "" {
		t.Fatal("csrfToken returned an empty session token")
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("CSRF cookies = %d, want one", len(cookies))
	}
	return token, cookies[0]
}

func newSubmitRequest(t *testing.T, cookie *http.Cookie, submitID, contentType string, body string) *http.Request {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "https://example.test/server/preferences", strings.NewReader(body))
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("Accept", "*/*")
	request.Header.Set("Referer", "https://example.test/server/preferences")
	request.AddCookie(cookie)
	return request
}

func TestStateChangingFormSubmission_ReplaysPersistedResultOnce(t *testing.T) {
	s := newTestServer(t)
	session, cookie := newSubmitTestSession(t, s)
	submitID, err := s.issueSubmitID(context.Background(), session)
	if err != nil {
		t.Fatalf("issueSubmitID: %v", err)
	}
	var calls atomic.Int32
	handler := s.submitReplayMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, "/done", http.StatusSeeOther)
	}))
	form := url.Values{"submit_id": {submitID}, "csrf_token": {session}, "action": {"save"}}
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, newSubmitRequest(t, cookie, submitID, "application/x-www-form-urlencoded", form.Encode()))

	// A new Server value models a process restart while retaining the database.
	restarted := &Server{database: s.database, config: s.config}
	second := httptest.NewRecorder()
	restarted.submitReplayMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		calls.Add(1)
	})).ServeHTTP(second, newSubmitRequest(t, cookie, submitID, "application/x-www-form-urlencoded", form.Encode()))
	if calls.Load() != 1 {
		t.Fatalf("handler call count = %d, want one across server instances", calls.Load())
	}
	for _, response := range []*httptest.ResponseRecorder{first, second} {
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/done" {
			t.Fatalf("response = %d, Location %q; want 303 to /done", response.Code, response.Header().Get("Location"))
		}
	}
}

func TestSubmitID_IsSignedSessionBoundAndExpires(t *testing.T) {
	s := newTestServer(t)
	session, _ := newSubmitTestSession(t, s)
	valid, err := s.issueSubmitID(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	if !s.validSubmitID(context.Background(), valid, session, time.Now()) {
		t.Fatal("new submit ID did not validate for its session")
	}
	if s.validSubmitID(context.Background(), valid, "different-session", time.Now()) {
		t.Fatal("submit ID validated for a different session")
	}
	expired, err := s.issueSubmitIDAt(context.Background(), session, time.Now().Add(-25*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if s.validSubmitID(context.Background(), expired, session, time.Now()) {
		t.Fatal("submit ID older than 24 hours validated")
	}
	replacement := "0"
	if valid[len(valid)-1:] == replacement {
		replacement = "1"
	}
	tampered := valid[:len(valid)-1] + replacement
	if s.validSubmitID(context.Background(), tampered, session, time.Now()) {
		t.Fatal("tampered submit ID validated")
	}
}

func TestStateChangingFormSubmission_ExpiredIDRedirectsWithNotice(t *testing.T) {
	s := newTestServer(t)
	session, cookie := newSubmitTestSession(t, s)
	expired, err := s.issueSubmitIDAt(context.Background(), session, time.Now().Add(-25*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	called := false
	handler := s.submitReplayMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	form := url.Values{"submit_id": {expired}, "csrf_token": {session}}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, newSubmitRequest(t, cookie, expired, "application/x-www-form-urlencoded", form.Encode()))
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil || response.Code != http.StatusSeeOther || called || location.Query().Get("form_expired") != "1" {
		t.Fatalf("response=%d location=%q called=%v; want redirect with expired-form notice", response.Code, response.Header().Get("Location"), called)
	}
}

func TestStateChangingFormSubmission_ExpiredIDWithoutRefererKeepsNoticeAndBaseURL(t *testing.T) {
	s := newTestServer(t)
	s.config.BaseURL = "/prefix"
	session, cookie := newSubmitTestSession(t, s)
	expired, err := s.issueSubmitIDAt(context.Background(), session, time.Now().Add(-25*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"submit_id": {expired}, "csrf_token": {session}}
	request := newSubmitRequest(t, cookie, expired, "application/x-www-form-urlencoded", form.Encode())
	request.Header.Del("Referer")
	response := httptest.NewRecorder()
	s.submitReplayMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expired submission reached the handler")
	})).ServeHTTP(response, request)
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil || response.Code != http.StatusSeeOther || location.RequestURI() != "/prefix/?form_expired=1" {
		t.Fatalf("response=%d location=%q; want base URL redirect with expired-form notice", response.Code, response.Header().Get("Location"))
	}
}

func TestStateChangingFormSubmission_ExpiredIDRejectsSchemeRelativeReferer(t *testing.T) {
	s := newTestServer(t)
	s.config.BaseURL = "/prefix"
	session, cookie := newSubmitTestSession(t, s)
	expired, err := s.issueSubmitIDAt(context.Background(), session, time.Now().Add(-25*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"submit_id": {expired}, "csrf_token": {session}}
	request := newSubmitRequest(t, cookie, expired, "application/x-www-form-urlencoded", form.Encode())
	request.Header.Set("Referer", "https://example.test//attacker.example/path")
	response := httptest.NewRecorder()
	s.submitReplayMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expired submission reached the handler")
	})).ServeHTTP(response, request)
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil || response.Code != http.StatusSeeOther || location.Host != "" || location.RequestURI() != "/prefix/?form_expired=1" {
		t.Fatalf("response=%d location=%q; want local base URL redirect with expired-form notice", response.Code, response.Header().Get("Location"))
	}
}

func TestStateChangingFormSubmission_ParsesMultipartSubmitID(t *testing.T) {
	s := newTestServer(t)
	session, cookie := newSubmitTestSession(t, s)
	submitID, err := s.issueSubmitID(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	var body strings.Builder
	writer := multipart.NewWriter(&body)
	for name, value := range map[string]string{"submit_id": submitID, "csrf_token": session, "action": "save"} {
		if err := writer.WriteField(name, value); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := newSubmitRequest(t, cookie, submitID, writer.FormDataContentType(), body.String())
	called := false
	response := httptest.NewRecorder()
	s.submitReplayMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = r.FormValue("action") == "save"
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(response, request)
	if !called || response.Code != http.StatusNoContent {
		t.Fatalf("handler called=%v response=%d; multipart form was not processed", called, response.Code)
	}
}

func TestStateChangingFormSubmission_InFlightTimeoutReturnsConflict(t *testing.T) {
	s := newTestServer(t)
	s.config.Limits.WriteTimeout = "50ms"
	session, cookie := newSubmitTestSession(t, s)
	submitID, err := s.issueSubmitID(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	finish := make(chan struct{})
	handler := s.submitReplayMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-finish
		w.WriteHeader(http.StatusNoContent)
	}))
	form := url.Values{"submit_id": {submitID}, "csrf_token": {session}}
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		handler.ServeHTTP(httptest.NewRecorder(), newSubmitRequest(t, cookie, submitID, "application/x-www-form-urlencoded", form.Encode()))
	}()
	<-started
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, newSubmitRequest(t, cookie, submitID, "application/x-www-form-urlencoded", form.Encode()))
	close(finish)
	<-firstDone
	if second.Code != http.StatusConflict || !strings.Contains(second.Body.String(), "Still processing. Reload in a moment.") {
		t.Fatalf("response=%d %q; want in-flight 409", second.Code, second.Body.String())
	}
}

func TestStateChangingFormSubmission_RequiresID(t *testing.T) {
	s := newTestServer(t)
	session, cookie := newSubmitTestSession(t, s)
	called := false
	handler := s.submitReplayMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	request := newSubmitRequest(t, cookie, "", "application/x-www-form-urlencoded", url.Values{"csrf_token": {session}}.Encode())
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || called {
		t.Fatalf("response=%d called=%v; want expired-form redirect without running handler", response.Code, called)
	}
}

func TestStateChangingFormSubmission_AllowsHarmlessStepsWithoutID(t *testing.T) {
	s := newTestServer(t)
	s.config.CSRF.Enabled = false
	request := httptest.NewRequest(http.MethodPost, "https://example.test/server/contact", strings.NewReader("step=submit"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	called := false
	response := httptest.NewRecorder()
	s.submitReplayMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(response, request)
	if !called || response.Code != http.StatusOK {
		t.Fatalf("handler called=%v response=%d; want harmless step to pass through", called, response.Code)
	}
}

func TestStateChangingFormSubmission_InjectsIDsOnlyForMarkedForms(t *testing.T) {
	ids := 0
	page, err := injectSubmitIDs([]byte(`<form method="post" data-submit-id="true" action="/one"></form><form method="post" data-submit-id="false" action="/contact"></form><form method="get" action="/search"></form>`), func() (string, error) {
		ids++
		return strings.Repeat("a", 64), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	text := string(page)
	if ids != 1 || strings.Count(text, `name="submit_id"`) != 1 || strings.Contains(text, `data-submit-id`) {
		t.Fatalf("marked POST forms got %d IDs and rendered %d fields: %s", ids, strings.Count(text, `name="submit_id"`), text)
	}
}
