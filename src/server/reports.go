package server

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

func (s *Server) handleBrowserReport(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, s.config.APIBasePath()+"/server/reports/")
	if name != "csp" && name != "nel" && name != "default" {
		s.handleNotFound(w, r)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || (name == "csp" && mediaType != "application/csp-report") || ((name == "nel" || name == "default") && mediaType != "application/reports+json") {
		writeLocalizedAPIError(w, http.StatusUnsupportedMediaType, ErrUnsupportedMediaType, requestErrorLanguage(r))
		return
	}
	clientIP := extractClientIP(r, s.config.TrustedProxies.Additional)
	minuteOK := s.allowRateLimit(r.Context(), "reports_minute", s.ratelimit, clientIP, 60, time.Minute, true)
	burstOK := s.allowRateLimit(r.Context(), "reports_burst", s.ratelimit, clientIP, 10, 10*time.Second, true)
	if !minuteOK || !burstOK {
		w.Header().Set("Retry-After", "10")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	var report any
	reader := io.LimitReader(r.Body, 1<<20)
	decodeErr := json.NewDecoder(reader).Decode(&report)
	count := 0
	switch value := report.(type) {
	case []any:
		count = len(value)
	case map[string]any:
		if name == "csp" {
			if _, ok := value["csp-report"]; ok {
				count = 1
			}
		} else {
			count = 1
		}
	}
	if decodeErr == nil && count > 0 && s.logger != nil {
		action := "security.browser_report"
		if name == "csp" {
			action = "security.csp_violation"
		}
		s.logger.WriteSecurity(fmt.Sprintf("%s route=%q media_type=%q report_count=%d client_ip=%q", action, name, mediaType, count, clientIP))
	}
	w.WriteHeader(http.StatusNoContent)
}
