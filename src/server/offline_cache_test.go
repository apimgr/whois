package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/apimgr/whois/src/common/constants"
)

func TestOfflineCacheSignalOnlyMarksSharedHTML(t *testing.T) {
	server := newTestServer(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>public</html>"))
	})
	handler := server.offlineCacheSignal(next)

	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("X-Offline-Cache"); got != "public" {
		t.Fatalf("public HTML signal = %q, want public", got)
	}
	if got := response.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("public HTML Cache-Control = %q, want no-store", got)
	}
	variant := response.Header().Get("X-Offline-Variant")
	if variant == "" || len(strings.Split(variant, ".")) != 3 {
		t.Fatalf("offline variant = %q, want three opaque components", variant)
	}
	if got := response.Header().Values("Vary"); len(got) != 2 || got[0] != "Cookie" || got[1] != "Accept-Language" {
		t.Fatalf("Vary = %#v, want Cookie and Accept-Language", got)
	}

	buildCookieRequest := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	buildCookieRequest.AddCookie(&http.Cookie{Name: constants.InternalName + "_build", Value: "build"})
	buildCookieResponse := httptest.NewRecorder()
	handler.ServeHTTP(buildCookieResponse, buildCookieRequest)
	if got := buildCookieResponse.Header().Get("X-Offline-Cache"); got != "public" {
		t.Fatalf("build-cookie HTML signal = %q, want public", got)
	}
	if got := buildCookieResponse.Header().Get("X-Offline-Variant"); got != variant {
		t.Fatalf("build-cookie variant = %q, want %q", got, variant)
	}

	preferenceRequest := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	preferenceRequest.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	preferenceRequest.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	preferenceRequest.AddCookie(&http.Cookie{Name: "csrf_token", Value: "opaque"})
	preferenceRequest.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"preferences":true}`)})
	preferenceResponse := httptest.NewRecorder()
	handler.ServeHTTP(preferenceResponse, preferenceRequest)
	if got := preferenceResponse.Header().Get("X-Offline-Cache"); got != "public" {
		t.Fatalf("shared preference HTML signal = %q, want public", got)
	}
	if got := preferenceResponse.Header().Get("X-Offline-Variant"); got == variant {
		t.Fatal("theme, language, and consent preferences did not produce a separate offline variant")
	}

	for _, tc := range []struct {
		name   string
		path   string
		method string
		cookie string
	}{
		{name: "homepage form", path: "/", method: http.MethodGet},
		{name: "own form", path: "/server/contact", method: http.MethodGet},
		{name: "CCPA forms", path: "/server/privacy", method: http.MethodGet},
		{name: "owner page", path: "/server/preferences/tokens", method: http.MethodGet},
		{name: "cookie", path: "/server/about", method: http.MethodGet, cookie: "owner_token=secret"},
		{name: "private cookie", path: "/server/about", method: http.MethodGet, cookie: "session=secret"},
		{name: "query variation", path: "/server/about?preview=1", method: http.MethodGet},
		{name: "post", path: "/server/about", method: http.MethodPost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.cookie != "" {
				req.Header.Set("Cookie", tc.cookie)
			}
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if got := rr.Header().Get("X-Offline-Cache"); got != "" {
				t.Fatalf("ineligible response signal = %q, want empty", got)
			}
		})
	}
}

func TestOfflineCacheSignalRequiresHTML(t *testing.T) {
	server := newTestServer(t)
	handler := server.offlineCacheSignal(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("X-Offline-Cache"); got != "" {
		t.Fatalf("JSON response signal = %q, want empty", got)
	}
}

func TestOfflineCacheSignalDoesNotMarkPrivateHTML(t *testing.T) {
	server := newTestServer(t)
	handler := server.offlineCacheSignal(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "private, no-store")
		w.WriteHeader(http.StatusOK)
	}))
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("X-Offline-Cache"); got != "" {
		t.Fatalf("private HTML signal = %q, want empty", got)
	}
}
