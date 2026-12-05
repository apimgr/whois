package server

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestTrackingMarkupRequiresAnalyticsConsentAndClearnet(t *testing.T) {
	server := newTestServer(t)
	server.config.Tracking.Type = "simple"
	request := httptest.NewRequest("GET", "/server/about", nil)
	funcs := server.consentTemplateFuncs(request)
	if got := funcs["trackingScript"].(func() template.HTML)(); got != "" {
		t.Fatalf("tracking script without consent = %q, want empty", got)
	}
	if got := funcs["trackingNoscript"].(func() template.HTML)(); got != "" {
		t.Fatalf("tracking noscript without consent = %q, want empty", got)
	}
	request.AddCookie(&http.Cookie{Name: consentCookieName, Value: url.QueryEscape(`{"essential":true,"analytics":true}`)})
	funcs = server.consentTemplateFuncs(request)
	if got := string(funcs["trackingScript"].(func() template.HTML)()); !strings.Contains(got, "simpleanalyticscdn.com/latest.js") {
		t.Fatalf("tracking script with consent = %q", got)
	}
	if got := string(funcs["trackingNoscript"].(func() template.HTML)()); !strings.Contains(got, "queue.simpleanalyticscdn.com/noscript.gif") {
		t.Fatalf("tracking noscript with consent = %q", got)
	}

	for _, overlay := range []struct {
		name string
		key  interface{}
		val  interface{}
	}{
		{name: "Tor", key: torRequestContextKey{}, val: "tor:1"},
		{name: "I2P", key: i2pRequestContextKey{}, val: true},
	} {
		t.Run(overlay.name, func(t *testing.T) {
			overlayRequest := request.WithContext(context.WithValue(request.Context(), overlay.key, overlay.val))
			overlayFuncs := server.consentTemplateFuncs(overlayRequest)
			if got := overlayFuncs["trackingScript"].(func() template.HTML)(); got != "" {
				t.Fatalf("overlay tracking script = %q, want empty", got)
			}
			if got := overlayFuncs["trackingNoscript"].(func() template.HTML)(); got != "" {
				t.Fatalf("overlay tracking noscript = %q, want empty", got)
			}
		})
	}
}

func TestSimpleAnalyticsMarkupUsesHeadAndBodyPositions(t *testing.T) {
	server := newTestServer(t)
	server.config.Tracking.Type = "simple"
	request := httptest.NewRequest("GET", "/server/about", nil)
	request.AddCookie(&http.Cookie{Name: consentCookieName, Value: url.QueryEscape(`{"essential":true,"analytics":true}`)})
	response := httptest.NewRecorder()
	server.handleAboutPage(response, request)
	body := response.Body.String()
	trackingScript := strings.Index(body, "simpleanalyticscdn.com/latest.js")
	headEnd := strings.Index(body, "</head>")
	toastRegion := strings.Index(body, `id="toast-container"`)
	trackingPixel := strings.Index(body, "queue.simpleanalyticscdn.com/noscript.gif")
	closingScript := strings.Index(body, `<script defer src=`)
	if trackingScript < 0 || headEnd < 0 || trackingScript > headEnd {
		t.Fatal("tracking script is missing from the document head")
	}
	if toastRegion < 0 || trackingPixel <= toastRegion || closingScript <= trackingPixel {
		t.Fatal("tracking noscript pixel is not after the toast region and before page scripts")
	}
}

func TestSimpleAnalyticsAddsOnlyItsScriptOriginToCSP(t *testing.T) {
	for _, test := range []struct {
		name        string
		tracking    string
		consent     bool
		overlay     bool
		path        string
		wantAllowed bool
	}{
		{name: "configured without consent", tracking: "simple"},
		{name: "consented HTML", tracking: "simple", consent: true, wantAllowed: true},
		{name: "consented WHOIS base path", tracking: "simple", consent: true, path: "/prefix/whois", wantAllowed: true},
		{name: "consented WHOIS page", tracking: "simple", consent: true, path: "/prefix/whois/example.com", wantAllowed: true},
		{name: "consented API response", tracking: "simple", consent: true},
		{name: "consented overlay", tracking: "simple", consent: true, overlay: true},
		{name: "disabled", tracking: "", wantAllowed: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := securityHeadersMiddleware("", "v1", false, false, nil, test.tracking)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			response := httptest.NewRecorder()
			request := httptest.NewRequest("GET", "http://example.test/", nil)
			if test.path != "" {
				request = httptest.NewRequest("GET", "http://example.test"+test.path, nil)
			}
			request.Header.Set("Accept", "text/html")
			if test.consent {
				request.AddCookie(&http.Cookie{Name: consentCookieName, Value: url.QueryEscape(`{"essential":true,"analytics":true}`)})
			}
			if test.name == "consented API response" {
				request = httptest.NewRequest("GET", "http://example.test/api/v1/server/about", nil)
				request.AddCookie(&http.Cookie{Name: consentCookieName, Value: url.QueryEscape(`{"essential":true,"analytics":true}`)})
			}
			if test.overlay {
				request = request.WithContext(context.WithValue(request.Context(), i2pRequestContextKey{}, true))
			}
			handler.ServeHTTP(response, request)
			allowed := strings.Contains(response.Header().Get("Content-Security-Policy"), "https://scripts.simpleanalyticscdn.com")
			if allowed != test.wantAllowed {
				t.Fatalf("Simple Analytics script CSP permission = %t, want %t", allowed, test.wantAllowed)
			}
		})
	}
}
