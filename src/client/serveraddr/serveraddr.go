// Package serveraddr validates candidate server URLs through autodiscovery.
package serveraddr

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/apimgr/whois/src/common/constants"
)

type discoveryResponse struct {
	OK   bool `json:"ok"`
	Data struct {
		Name string `json:"name"`
	} `json:"data"`
}

// Candidate identifies a URL source. Required candidates fail resolution immediately.
type Candidate struct {
	URL      string
	Source   string
	Required bool
}

// Resolve checks candidates in order and returns the first matching project server.
func Resolve(ctx context.Context, candidates []Candidate) (string, []string, error) {
	var tried []string
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate.URL) == "" {
			continue
		}
		tried = append(tried, displayURL(candidate.URL))
		checked, err := Check(ctx, candidate.URL)
		if err == nil {
			return checked, tried, nil
		}
		if candidate.Required {
			return "", tried, fmt.Errorf("%s %q failed server discovery: %w", candidate.Source, displayURL(candidate.URL), err)
		}
	}
	return "", tried, nil
}

func displayURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "(invalid URL)"
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

// Check confirms that raw is an HTTP(S) base URL for this project's server.
func Check(ctx context.Context, raw string) (string, error) {
	return check(ctx, raw, &http.Client{Timeout: 5 * time.Second})
}

// IsValid reports whether raw is a reachable server for this project.
func IsValid(ctx context.Context, raw string) bool {
	_, err := Check(ctx, raw)
	return err == nil
}

func check(ctx context.Context, raw string, client *http.Client) (normalized string, resultErr error) {
	base, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Hostname() == "" || base.User != nil {
		return "", fmt.Errorf("server URL must be an absolute HTTP(S) URL")
	}
	base.RawQuery = ""
	base.Fragment = ""
	base.Path = strings.TrimRight(base.Path, "/")
	normalized = strings.TrimRight(base.String(), "/")
	discoveryURL := *base
	discoveryURL.Path += "/api/autodiscover"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL.String(), nil)
	if err != nil {
		return "", fmt.Errorf("create autodiscovery request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("autodiscovery request failed: %w", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil && resultErr == nil {
			resultErr = fmt.Errorf("close autodiscovery response: %w", err)
		}
	}()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("autodiscovery returned HTTP %d", response.StatusCode)
	}
	var document discoveryResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&document); err != nil {
		return "", fmt.Errorf("invalid autodiscovery response: %w", err)
	}
	if !document.OK || document.Data.Name != constants.InternalName {
		return "", fmt.Errorf("URL is not a %s server", constants.InternalName)
	}
	return normalized, nil
}
