package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/apimgr/whois/src/common/constants"
)

// offlineCacheSignal marks only shared, form-free HTML pages as eligible for a
// service-worker offline copy and isolates theme, language, and consent variants.
func (s *Server) offlineCacheSignal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		variant := offlineVariant(themeFromRequest(r), LangFromContext(r.Context()), getConsentFromRequest(r))
		if r.Method != http.MethodGet || r.URL.RawQuery != "" || hasVisitorCookie(s, r) || !isOfflinePublicPage(s.GetBaseURL(r), r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		addVaryHeader(w.Header(), "Cookie")
		addVaryHeader(w.Header(), "Accept-Language")
		next.ServeHTTP(&offlineSignalWriter{ResponseWriter: w, variant: variant}, r)
	})
}

func hasVisitorCookie(s *Server, r *http.Request) bool {
	allowed := map[string]bool{
		"theme": true, "lang": true, consentCookieName: true,
		constants.InternalName + "_build": true,
	}
	csrfCookieName := s.config.CSRF.CookieName
	if csrfCookieName == "" {
		csrfCookieName = "csrf_token"
	}
	allowed[csrfCookieName] = true
	for _, cookie := range r.Cookies() {
		if cookie.Name == ownerTokenCookieName || cookie.Name == "session" || cookie.Name == "caswhois_token_view" {
			return true
		}
		if !allowed[cookie.Name] {
			return true
		}
	}
	return false
}

func offlineVariant(theme, lang string, consent *consentCookie) string {
	consentValue := "unset"
	if consent != nil {
		consentValue = "e"
		if consent.Preferences {
			consentValue += "p"
		}
		if consent.Analytics {
			consentValue += "a"
		}
	}
	return hashOfflineVariantPart(theme) + "." + hashOfflineVariantPart(lang) + "." + hashOfflineVariantPart(consentValue)
}

func hashOfflineVariantPart(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func isOfflinePublicPage(base, requestPath string) bool {
	path := requestPath
	if base != "" && base != "/" {
		if requestPath != base && !strings.HasPrefix(requestPath, strings.TrimSuffix(base, "/")+"/") {
			return false
		}
		path = strings.TrimPrefix(requestPath, strings.TrimSuffix(base, "/"))
	}
	switch path {
	case "/server/about", "/about", "/server/docs", "/docs",
		"/server/help", "/server/terms", "/server/dpo",
		"/server/security", "/server/security/policy":
		return true
	default:
		return false
	}
}

type offlineSignalWriter struct {
	http.ResponseWriter
	wroteHeader bool
	variant     string
}

func (w *offlineSignalWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	if status >= http.StatusOK && status < http.StatusMultipleChoices &&
		strings.HasPrefix(strings.ToLower(w.Header().Get("Content-Type")), "text/html") {
		if strings.Contains(strings.ToLower(w.Header().Get("Cache-Control")), "private") {
			w.ResponseWriter.WriteHeader(status)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Offline-Cache", "public")
		w.Header().Set("X-Offline-Variant", w.variant)
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *offlineSignalWriter) Write(data []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

func (w *offlineSignalWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
