package server

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	submitIDLifetime = 24 * time.Hour
	submitBodyLimit  = 64 << 10
	submitErrorBody  = "form submission could not be completed\n"
)

var (
	formOpenTagPattern       = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	submitIDMarkedPattern    = regexp.MustCompile(`(?i)\bdata-submit-id\s*=\s*(?:"true"|'true')`)
	postFormPattern          = regexp.MustCompile(`(?i)\bmethod\s*=\s*(?:"post"|'post')`)
	submitIDAttributePattern = regexp.MustCompile(`(?i)\s+data-submit-id\s*=\s*(?:"(?:true|false)"|'(?:true|false)')`)
)

type replayResponseWriter struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	overflow bool
}

func (w *replayResponseWriter) Header() http.Header { return w.header }
func (w *replayResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *replayResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if len(body) > submitBodyLimit-w.body.Len() {
		w.overflow = true
		return len(body), nil
	}
	return w.body.Write(body)
}

func (s *Server) issueSubmitID(ctx context.Context, session string) (string, error) {
	return s.issueSubmitIDAt(ctx, session, time.Now())
}

func (s *Server) issueSubmitIDAt(ctx context.Context, session string, issued time.Time) (string, error) {
	secret, err := s.database.AppSecret(ctx, "csrf_token_secret")
	if err != nil {
		return "", err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	stamp := strconv.FormatInt(issued.Unix(), 10)
	sessionHash := sha256.Sum256([]byte(session))
	message := "whois-submit-v1\n" + stamp + "\n" + hex.EncodeToString(nonce) + "\n" + hex.EncodeToString(sessionHash[:])
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(message))
	return stamp + "." + hex.EncodeToString(nonce) + "." + hex.EncodeToString(mac.Sum(nil)), nil
}

func (s *Server) validSubmitID(ctx context.Context, id, session string, now time.Time) bool {
	parts := strings.Split(id, ".")
	if len(parts) != 3 || len(parts[1]) != 32 || len(parts[2]) != sha256.Size*2 {
		return false
	}
	issuedUnix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	issued := time.Unix(issuedUnix, 0)
	if issued.After(now.Add(time.Minute)) || now.Sub(issued) > submitIDLifetime {
		return false
	}
	nonce, err := hex.DecodeString(parts[1])
	if err != nil || len(nonce) != 16 {
		return false
	}
	sig, err := hex.DecodeString(parts[2])
	if err != nil || len(sig) != sha256.Size {
		return false
	}
	sessionHash := sha256.Sum256([]byte(session))
	message := "whois-submit-v1\n" + parts[0] + "\n" + parts[1] + "\n" + hex.EncodeToString(sessionHash[:])
	check := func(key []byte) bool {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(message))
		return hmac.Equal(sig, mac.Sum(nil))
	}
	for _, key := range s.submitSecretCandidates(ctx, now) {
		if check(key) {
			return true
		}
	}
	return false
}

func (s *Server) submitSecretCandidates(ctx context.Context, now time.Time) [][]byte {
	current, err := s.database.AppSecret(ctx, "csrf_token_secret")
	if err != nil {
		return nil
	}
	keys := [][]byte{current}
	var previous, until string
	if err := s.database.Read().QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='csrf_token_secret_previous'`).Scan(&previous); err != nil {
		return keys
	}
	if err := s.database.Read().QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='csrf_token_secret_previous_until'`).Scan(&until); err != nil {
		return keys
	}
	deadline, err := time.Parse(time.RFC3339, until)
	if err != nil || !now.Before(deadline) {
		return keys
	}
	key, err := base64.StdEncoding.DecodeString(previous)
	if err == nil && len(key) == sha256.Size {
		keys = append(keys, key)
	}
	return keys
}

func injectSubmitIDs(document []byte, issue func() (string, error)) ([]byte, error) {
	indices := formOpenTagPattern.FindAllIndex(document, -1)
	if len(indices) == 0 {
		return document, nil
	}
	var result bytes.Buffer
	last := 0
	for _, index := range indices {
		tag := string(document[index[0]:index[1]])
		marked := submitIDMarkedPattern.MatchString(tag)
		post := postFormPattern.MatchString(tag)
		cleanTag := submitIDAttributePattern.ReplaceAllString(tag, "")
		result.Write(document[last:index[0]])
		result.WriteString(cleanTag)
		if post && marked {
			id, err := issue()
			if err != nil {
				return nil, err
			}
			if id != "" {
				result.WriteString(`<input type="hidden" name="submit_id" value="` + id + `">`)
			}
		}
		last = index[1]
	}
	result.Write(document[last:])
	return result.Bytes(), nil
}

func (s *Server) submitReplayMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !isHTMLFormRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		if s.csrfRequired(r) && !s.csrfValid(r) {
			s.rejectCSRF(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
		var err error
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
			err = r.ParseMultipartForm(8 << 20)
		} else {
			err = r.ParseForm()
		}
		if err != nil {
			http.Error(w, "invalid form submission", http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/whois" || r.URL.Path == "/server/docs/graphql" {
			next.ServeHTTP(w, r)
			return
		}
		if harmlessFormStep(r) {
			next.ServeHTTP(w, r)
			return
		}
		id := strings.TrimSpace(r.PostForm.Get("submit_id"))
		session := s.submitSession(r)
		if id == "" || session == "" || !s.validSubmitID(r.Context(), id, session, time.Now()) {
			s.redirectExpiredForm(w, r)
			return
		}
		sessionHash := sha256.Sum256([]byte(session))
		claim, err := s.claimSubmit(r.Context(), hex.EncodeToString(sessionHash[:]), id)
		if err != nil {
			http.Error(w, "form submission could not be recorded", http.StatusInternalServerError)
			return
		}
		if !claim {
			s.waitForSubmit(w, r, hex.EncodeToString(sessionHash[:]), id)
			return
		}
		capture := &replayResponseWriter{header: make(http.Header)}
		completed := false
		defer func() {
			if completed {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = s.completeSubmit(ctx, hex.EncodeToString(sessionHash[:]), id, http.StatusInternalServerError, http.Header{"Content-Type": {"text/plain; charset=utf-8"}}, []byte(submitErrorBody))
		}()
		next.ServeHTTP(capture, r)
		status := capture.status
		if status == 0 {
			status = http.StatusOK
		}
		if capture.overflow {
			status = http.StatusInternalServerError
			capture.header = http.Header{"Content-Type": {"text/plain; charset=utf-8"}}
			capture.body.Reset()
			_, _ = capture.body.WriteString(submitErrorBody)
		}
		if err := s.completeSubmit(r.Context(), hex.EncodeToString(sessionHash[:]), id, status, capture.header, capture.body.Bytes()); err != nil {
			http.Error(w, "form submission outcome could not be recorded", http.StatusInternalServerError)
			return
		}
		completed = true
		writeSubmitReplay(w, status, capture.header, capture.body.Bytes())
	})
}

func (s *Server) submitSession(r *http.Request) string {
	name := s.config.CSRF.CookieName
	if name == "" {
		name = "csrf_token"
	}
	cookie, err := r.Cookie(name)
	if err != nil || !s.validCSRFToken(r.Context(), cookie.Value) {
		return ""
	}
	return cookie.Value
}

func harmlessFormStep(r *http.Request) bool {
	if r.URL.Path != "/server/contact" {
		return false
	}
	step := r.PostForm.Get("step")
	return step == "submit" || step == "edit"
}

func (s *Server) redirectExpiredForm(w http.ResponseWriter, r *http.Request) {
	target := s.withBaseURL(r, "/")
	if referer, err := url.Parse(r.Referer()); err == nil && referer.IsAbs() && referer.Host == r.Host && (referer.Scheme == "http" || referer.Scheme == "https") && strings.HasPrefix(referer.Path, "/") && !strings.HasPrefix(referer.Path, "//") && !strings.Contains(referer.Path, "\\") {
		query := referer.Query()
		query.Set("form_expired", "1")
		referer.RawQuery = query.Encode()
		target = referer.RequestURI()
	} else {
		fallback, err := url.Parse(target)
		if err != nil {
			fallback = &url.URL{Path: "/"}
		}
		query := fallback.Query()
		query.Set("form_expired", "1")
		fallback.RawQuery = query.Encode()
		target = fallback.RequestURI()
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Server) claimSubmit(ctx context.Context, session, id string) (bool, error) {
	var inserted bool
	err := s.database.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO form_submissions(session_key,submit_id,state,updated_at) VALUES(?,?,'in_flight',?) ON CONFLICT(session_key,submit_id) DO NOTHING`, session, id, time.Now().Unix())
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		inserted = n == 1
		return err
	})
	return inserted, err
}

func (s *Server) completeSubmit(ctx context.Context, session, id string, status int, header http.Header, body []byte) error {
	encodedHeader, err := json.Marshal(header)
	if err != nil {
		return err
	}
	secret, err := s.database.AppSecret(ctx, "csrf_token_secret")
	if err != nil {
		return err
	}
	sealedHeader, err := sealSubmitData(secret, encodedHeader)
	if err != nil {
		return err
	}
	sealedBody, err := sealSubmitData(secret, body)
	if err != nil {
		return err
	}
	return s.database.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE form_submissions SET state='completed',status=?,response_headers=?,response_body=?,updated_at=? WHERE session_key=? AND submit_id=? AND state='in_flight'`, status, sealedHeader, sealedBody, time.Now().Unix(), session, id)
		return err
	})
}

func (s *Server) waitForSubmit(w http.ResponseWriter, r *http.Request, session, id string) {
	timeout := parseDurationDefault(s.config.Limits.WriteTimeout, 30*time.Second)
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		var state string
		var status int
		var rawHeader, body []byte
		err := s.database.Read().QueryRowContext(r.Context(), `SELECT state,status,response_headers,response_body FROM form_submissions WHERE session_key=? AND submit_id=?`, session, id).Scan(&state, &status, &rawHeader, &body)
		if err == nil && state == "completed" {
			var header http.Header
			var plainHeader, plainBody []byte
			opened := false
			for _, secret := range s.submitSecretCandidates(r.Context(), time.Now()) {
				var headerErr, bodyErr error
				plainHeader, headerErr = openSubmitData(secret, rawHeader)
				plainBody, bodyErr = openSubmitData(secret, body)
				if headerErr == nil && bodyErr == nil && json.Unmarshal(plainHeader, &header) == nil {
					opened = true
					break
				}
			}
			if !opened {
				http.Error(w, "form submission result unavailable", http.StatusInternalServerError)
				return
			}
			writeSubmitReplay(w, status, header, plainBody)
			return
		}
		if err != nil && err != sql.ErrNoRows {
			http.Error(w, "form submission result unavailable", http.StatusInternalServerError)
			return
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			http.Error(w, "Still processing. Reload in a moment.", http.StatusConflict)
			return
		case <-r.Context().Done():
			return
		}
	}
}

func sealSubmitData(secret, value []byte) ([]byte, error) {
	key := sha256.Sum256(append([]byte("whois-submit-result-v1\x00"), secret...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, value, nil), nil
}

func openSubmitData(secret, value []byte) ([]byte, error) {
	key := sha256.Sum256(append([]byte("whois-submit-result-v1\x00"), secret...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(value) < aead.NonceSize() {
		return nil, fmt.Errorf("invalid stored submission result")
	}
	return aead.Open(nil, value[:aead.NonceSize()], value[aead.NonceSize():], nil)
}

func isHTMLFormRequest(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && (mediaType == "application/x-www-form-urlencoded" || mediaType == "multipart/form-data")
}

func writeSubmitReplay(w http.ResponseWriter, status int, header http.Header, body []byte) {
	for name, values := range header {
		w.Header()[name] = append([]string(nil), values...)
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func executePageTemplate(s *Server, tmpl interface {
	ExecuteTemplate(io.Writer, string, any) error
}, w http.ResponseWriter, name string, data any) error {
	var rendered bytes.Buffer
	if err := tmpl.ExecuteTemplate(&rendered, name, data); err != nil {
		return err
	}
	if s == nil {
		_, err := w.Write(rendered.Bytes())
		return err
	}
	pageData, ok := data.(interface{ submitSessionToken() string })
	if !ok {
		return fmt.Errorf("page data does not provide a submission session")
	}
	session := pageData.submitSessionToken()
	body, err := injectSubmitIDs(rendered.Bytes(), func() (string, error) {
		if s.database == nil || session == "" {
			return "", nil
		}
		return s.issueSubmitID(context.Background(), session)
	})
	if err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}
