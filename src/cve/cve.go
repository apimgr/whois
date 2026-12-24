package cve

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/whois/src/config"
)

const (
	pageSize       = 2000
	pageTimeout    = 5 * time.Minute
	maxAge         = 72 * time.Hour
	trivyLayerType = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"
)

type Logger interface{ Warnf(string, ...any) }
type Clock interface {
	Now() time.Time
	Wait(context.Context, time.Duration) error
}
type realClock struct{}

func (realClock) Now() time.Time { return time.Now().UTC() }
func (realClock) Wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type stdLogger struct{}

func (stdLogger) Warnf(f string, a ...any) { log.Printf(f, a...) }

// Updater downloads and atomically installs the NVD and optional Trivy data.
type Updater struct {
	dir         string
	client      *http.Client
	now         Clock
	logger      Logger
	updateMu    sync.Mutex
	statusMu    sync.RWMutex
	lastRequest time.Time
	failed      map[string]bool
}

func New(dir string, client *http.Client, now Clock, logger Logger) *Updater {
	if client == nil {
		client = &http.Client{}
	}
	if now == nil {
		now = realClock{}
	}
	if logger == nil {
		logger = stdLogger{}
	}
	return &Updater{dir: dir, client: client, now: now, logger: logger, failed: make(map[string]bool)}
}

// Update refreshes both datasets. It aggregates errors so one database can still update if the other fails.
func (u *Updater) Update(ctx context.Context, cveCfg config.CVEConfig, trivyCfg config.TrivyConfig) error {
	u.updateMu.Lock()
	defer u.updateMu.Unlock()
	var errs []error
	nvdErr := u.updateNVD(ctx, cveCfg)
	if nvdErr != nil {
		u.logger.Warnf("NVD update failed: %v", nvdErr)
		errs = append(errs, fmt.Errorf("NVD: %w", nvdErr))
	}
	u.statusMu.Lock()
	u.failed["cve_nvd"] = nvdErr != nil
	u.statusMu.Unlock()
	if trivyCfg.Enabled {
		trivyErr := u.updateTrivy(ctx, trivyCfg)
		if trivyErr != nil {
			u.logger.Warnf("Trivy update failed: %v", trivyErr)
			errs = append(errs, fmt.Errorf("trivy: %w", trivyErr))
		}
		u.statusMu.Lock()
		u.failed["trivy_db"] = trivyErr != nil
		u.statusMu.Unlock()
	}
	return errors.Join(errs...)
}

type nvdResponse struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE json.RawMessage `json:"cve"`
	} `json:"vulnerabilities"`
}

func (u *Updater) updateNVD(ctx context.Context, cfg config.CVEConfig) error {
	dir := filepath.Join(u.dir, "security", "cve")
	path := filepath.Join(dir, "nvd.json")
	old, oldErr := readRecords(path)
	last := readTime(filepath.Join(dir, ".last_updated"))
	if cfg.Source == "" {
		return errors.New("NVD source is empty")
	}
	source, err := url.Parse(cfg.Source)
	if err != nil || source.Scheme != "https" || source.Host == "" {
		return errors.New("NVD source must be an HTTPS URL")
	}
	merged := make(map[string]json.RawMessage, len(old))
	for id, record := range old {
		merged[id] = record
	}
	windows := [][2]time.Time{{}}
	if len(old) > 0 && !last.IsZero() {
		start, end := last.Add(-24*time.Hour), u.now.Now()
		windows = windows[:0]
		for start.Before(end) {
			stop := start.Add(120 * 24 * time.Hour)
			if stop.After(end) {
				stop = end
			}
			windows = append(windows, [2]time.Time{start, stop})
			start = stop
		}
	}
	skipped, firstBad := 0, ""
	for _, window := range windows {
		startIndex, total := 0, -1
		for total < 0 || startIndex < total {
			endpoint, err := url.Parse(cfg.Source)
			if err != nil {
				return err
			}
			q := endpoint.Query()
			q.Set("resultsPerPage", strconv.Itoa(pageSize))
			q.Set("startIndex", strconv.Itoa(startIndex))
			if !window[0].IsZero() {
				q.Set("lastModStartDate", window[0].UTC().Format("2006-01-02T15:04:05.000Z"))
				q.Set("lastModEndDate", window[1].UTC().Format("2006-01-02T15:04:05.000Z"))
			}
			endpoint.RawQuery = q.Encode()
			body, err := u.getNVD(ctx, endpoint.String(), cfg.APIKey)
			if err != nil {
				return err
			}
			var page nvdResponse
			if err := json.Unmarshal(body, &page); err != nil {
				return fmt.Errorf("invalid NVD response: %w", err)
			}
			if page.StartIndex != startIndex || page.TotalResults < 0 || (len(page.Vulnerabilities) == 0 && page.TotalResults > startIndex) {
				return errors.New("incomplete NVD pagination")
			}
			if total < 0 {
				total = page.TotalResults
			} else if total != page.TotalResults {
				return errors.New("NVD pagination total changed")
			}
			valid := 0
			for _, item := range page.Vulnerabilities {
				var fields struct {
					ID        string `json:"id"`
					Published string `json:"published"`
					Modified  string `json:"lastModified"`
				}
				if err := json.Unmarshal(item.CVE, &fields); err != nil || fields.ID == "" || !validTimestamp(fields.Published) || !validTimestamp(fields.Modified) {
					skipped++
					if firstBad == "" {
						firstBad = fields.ID
					}
					continue
				}
				valid++
				merged[fields.ID] = append(json.RawMessage(nil), item.CVE...)
			}
			if len(page.Vulnerabilities) > 0 && valid == 0 {
				return errors.New("non-empty NVD page has no valid records")
			}
			startIndex += len(page.Vulnerabilities)
			if startIndex > total {
				return errors.New("NVD pagination exceeded totalResults")
			}
		}
	}
	if skipped > 0 {
		u.logger.Warnf("skipped %d invalid NVD records; first CVE id %q", skipped, firstBad)
	}
	if len(merged) == 0 && oldErr != nil {
		return errors.New("NVD response contains no valid records")
	}
	out := make([]json.RawMessage, 0, len(merged))
	for _, record := range merged {
		out = append(out, record)
	}
	data, err := json.Marshal(out)
	if err != nil {
		return err
	}
	if err := atomicWrite(path, data, 0644); err != nil {
		return err
	}
	return writeTime(filepath.Join(dir, ".last_updated"), u.now.Now())
}

func validTimestamp(s string) bool {
	if _, err := time.Parse("2006-01-02T15:04:05.999", s); err == nil {
		return true
	}
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil
}
func readRecords(path string) (map[string]json.RawMessage, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var arr []json.RawMessage
	if err = json.Unmarshal(b, &arr); err != nil || len(arr) == 0 {
		return nil, errors.New("invalid or empty NVD file")
	}
	out := make(map[string]json.RawMessage, len(arr))
	for _, r := range arr {
		var v struct {
			ID        string `json:"id"`
			Published string `json:"published"`
			Modified  string `json:"lastModified"`
		}
		if json.Unmarshal(r, &v) != nil || v.ID == "" || !validTimestamp(v.Published) || !validTimestamp(v.Modified) {
			return nil, errors.New("invalid NVD record")
		}
		out[v.ID] = r
	}
	return out, nil
}

func (u *Updater) getNVD(ctx context.Context, target, key string) ([]byte, error) {
	limit := time.Second * 6
	if key != "" {
		limit = 600 * time.Millisecond
	}
	if !u.lastRequest.IsZero() {
		wait := limit - u.now.Now().Sub(u.lastRequest)
		if wait > 0 {
			if err := u.now.Wait(ctx, wait); err != nil {
				return nil, err
			}
		}
	}
	u.lastRequest = u.now.Now()
	requestCtx, cancel := context.WithTimeout(ctx, pageTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	if key != "" {
		req.Header.Set("apiKey", key)
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("NVD returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (128<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 128<<20 {
		return nil, errors.New("NVD page is too large")
	}
	return body, nil
}

type trivyManifest struct {
	Layers []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
	} `json:"layers"`
}
type trivyMetadata struct {
	NextUpdate time.Time `json:"NextUpdate"`
}

func (u *Updater) updateTrivy(ctx context.Context, cfg config.TrivyConfig) error {
	dir := filepath.Join(u.dir, "security", "trivy")
	if m, err := os.ReadFile(filepath.Join(dir, "metadata.json")); err == nil {
		var meta trivyMetadata
		if json.Unmarshal(m, &meta) == nil && meta.NextUpdate.After(u.now.Now()) {
			return nil
		}
	}
	host, repo, tag, err := parseOCI(cfg.Source)
	if err != nil {
		return err
	}
	base := "https://" + host
	manifestURL := base + "/v2/" + repo + "/manifests/" + tag
	manifestBytes, err := u.registryGet(ctx, manifestURL, "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")
	if err != nil {
		return err
	}
	var manifest trivyManifest
	if err = json.Unmarshal(manifestBytes, &manifest); err != nil {
		return err
	}
	var digest string
	for _, layer := range manifest.Layers {
		if layer.MediaType == trivyLayerType {
			digest = layer.Digest
			break
		}
	}
	if digest == "" {
		return errors.New("trivy manifest has no database layer")
	}
	blob, err := u.registryGet(ctx, base+"/v2/"+repo+"/blobs/"+digest, "")
	if err != nil {
		return err
	}
	gz, err := gzip.NewReader(bytes.NewReader(blob))
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		name := filepath.Base(filepath.Clean(h.Name))
		if name != "trivy.db" && name != "metadata.json" {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > 2<<30 {
			return errors.New("invalid Trivy archive entry")
		}
		b, e := io.ReadAll(io.LimitReader(tr, h.Size+1))
		if e != nil || int64(len(b)) != h.Size {
			return errors.New("short Trivy archive entry")
		}
		files[name] = b
	}
	if len(files["trivy.db"]) == 0 || len(files["metadata.json"]) == 0 {
		return errors.New("trivy layer is missing required files")
	}
	var meta trivyMetadata
	if err = json.Unmarshal(files["metadata.json"], &meta); err != nil || meta.NextUpdate.IsZero() {
		return errors.New("invalid Trivy metadata")
	}
	return atomicDir(dir, files, u.now.Now())
}

func parseOCI(source string) (string, string, string, error) {
	s := strings.TrimPrefix(source, "oci://")
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return "", "", "", errors.New("invalid OCI source")
	}
	name := strings.Split(parts[1], "@")[0]
	i := strings.LastIndex(name, ":")
	if i < 0 {
		return "", "", "", errors.New("OCI source must include a tag")
	}
	if parts[0] == "" || strings.Contains(name, "..") {
		return "", "", "", errors.New("invalid OCI source")
	}
	return parts[0], name[:i], name[i+1:], nil
}
func (u *Updater) registryGet(ctx context.Context, target, accept string) ([]byte, error) {
	request := func(requestCtx context.Context, token string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return u.client.Do(req)
	}
	requestCtx, cancel := context.WithTimeout(ctx, pageTimeout)
	defer cancel()
	resp, err := request(requestCtx, "")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		challenge := resp.Header.Get("WWW-Authenticate")
		_ = resp.Body.Close()
		realm, service, scope, ok := parseChallenge(challenge)
		if !ok {
			return nil, errors.New("unsupported registry authentication challenge")
		}
		tokenURL, err := url.Parse(realm)
		if err != nil || tokenURL.Scheme != "https" || tokenURL.Host == "" {
			return nil, errors.New("registry token endpoint must use HTTPS")
		}
		query := tokenURL.Query()
		query.Set("service", service)
		query.Set("scope", scope)
		tokenURL.RawQuery = query.Encode()
		tokenReq, err := http.NewRequestWithContext(requestCtx, http.MethodGet, tokenURL.String(), nil)
		if err != nil {
			return nil, err
		}
		tokenResp, err := u.client.Do(tokenReq)
		if err != nil {
			return nil, err
		}
		defer tokenResp.Body.Close()
		if tokenResp.StatusCode/100 != 2 {
			return nil, fmt.Errorf("registry token returned HTTP %d", tokenResp.StatusCode)
		}
		tokenBody, err := io.ReadAll(io.LimitReader(tokenResp.Body, (1<<20)+1))
		if err != nil {
			return nil, err
		}
		if len(tokenBody) > 1<<20 {
			return nil, errors.New("registry token response is too large")
		}
		var value struct {
			Token       string `json:"token"`
			AccessToken string `json:"access_token"`
		}
		if err := json.Unmarshal(tokenBody, &value); err != nil {
			return nil, errors.New("invalid registry token response")
		}
		token := value.Token
		if token == "" {
			token = value.AccessToken
		}
		resp, err = request(requestCtx, token)
		if err != nil {
			return nil, err
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("registry returned HTTP %d", resp.StatusCode)
	}
	limit := int64(8 << 20)
	if strings.Contains(target, "/blobs/") {
		limit = 2 << 30
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("registry response is too large")
	}
	return body, nil
}
func parseChallenge(s string) (string, string, string, bool) {
	if !strings.HasPrefix(s, "Bearer ") {
		return "", "", "", false
	}
	attrs := map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(s, "Bearer "), ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 {
			attrs[kv[0]] = strings.Trim(kv[1], "\"")
		}
	}
	return attrs["realm"], attrs["service"], attrs["scope"], attrs["realm"] != ""
}
func atomicWrite(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	owned := true
	defer func() {
		if owned {
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	owned = false
	return nil
}
func readTime(path string) time.Time {
	b, e := os.ReadFile(path)
	if e != nil {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	return t
}
func writeTime(path string, t time.Time) error {
	return atomicWrite(path, []byte(t.UTC().Format(time.RFC3339)+"\n"), 0644)
}
func atomicDir(path string, files map[string][]byte, now time.Time) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	stage := filepath.Join(parent, ".trivy.new")
	old := filepath.Join(parent, ".trivy.old")
	if err := recoverAtomicDir(path, stage, old); err != nil {
		return err
	}
	if _, err := os.Lstat(stage); err == nil {
		return errors.New("trivy staging path already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, err := os.Lstat(old); err == nil {
		return errors.New("trivy prior-data path already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Mkdir(stage, 0755); err != nil {
		return err
	}
	stageOwned := true
	defer func() {
		if stageOwned {
			_ = os.RemoveAll(stage)
		}
	}()
	for name, data := range files {
		if name != "trivy.db" && name != "metadata.json" {
			return errors.New("unexpected Trivy staging file")
		}
		if err := os.WriteFile(filepath.Join(stage, name), data, 0644); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(stage, ".last_updated"), []byte(now.UTC().Format(time.RFC3339)+"\n"), 0644); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		if err := os.Rename(path, old); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(stage, path); err != nil {
		if _, oldErr := os.Stat(old); oldErr == nil {
			_ = os.Rename(old, path)
		}
		return err
	}
	stageOwned = false
	if _, err := os.Stat(old); err == nil {
		return os.RemoveAll(old)
	}
	return nil
}

func recoverAtomicDir(path, stage, old string) error {
	_, pathErr := os.Lstat(path)
	_, oldErr := os.Lstat(old)
	if oldErr == nil {
		if os.IsNotExist(pathErr) {
			if err := os.Rename(old, path); err != nil {
				return err
			}
		} else if pathErr == nil {
			if err := os.RemoveAll(old); err != nil {
				return err
			}
		} else {
			return pathErr
		}
	} else if !os.IsNotExist(oldErr) {
		return oldErr
	}
	if _, err := os.Lstat(stage); err == nil {
		if err := os.RemoveAll(stage); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Check reports the freshness status for one dataset without exposing paths or source details.
func (u *Updater) Check(name string, enabled bool) string {
	if !enabled {
		return ""
	}
	u.statusMu.RLock()
	defer u.statusMu.RUnlock()
	if name != "cve_nvd" && name != "trivy_db" {
		return "error"
	}
	dataset := "trivy"
	data := filepath.Join(u.dir, "security", dataset, "trivy.db")
	if name == "cve_nvd" {
		dataset = "cve"
		data = filepath.Join(u.dir, "security", dataset, "nvd.json")
	}
	dir := filepath.Join(u.dir, "security", dataset)
	if _, err := os.Stat(data); err != nil {
		return "error"
	}
	if u.failed[name] {
		return "degraded"
	}
	if t := readTime(filepath.Join(dir, ".last_updated")); t.IsZero() || u.now.Now().Sub(t) > maxAge {
		return "degraded"
	}
	return "ok"
}
