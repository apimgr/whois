package blocklist

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	BuiltInID  = "firehol_level1"
	BuiltInURL = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
	maxWire    = 64 << 20
	maxDecoded = 256 << 20
)

type Source struct {
	ID, Type, URL, Format string
	Enabled               bool
}

type entry struct {
	network *net.IPNet
	domain  string
	wild    bool
}

type sourceState struct {
	source  Source
	items   []entry
	skipped int
	last    time.Time
	err     string
}

type Manager struct {
	mu         sync.RWMutex
	updateMu   sync.Mutex
	autoUpdate bool
	started    bool
	dir        string
	client     *http.Client
	trusted    []*net.IPNet
	sources    map[string]*sourceState
}

type Summary struct {
	Sources    []SummarySource `json:"sources"`
	TotalRules int             `json:"total_rules"`
}

type SummarySource struct {
	ID        string `json:"id"`
	RuleCount int    `json:"rule_count"`
	Skipped   int    `json:"skipped_entries"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func New(dir string, extra []Source, trusted []string) (*Manager, error) {
	m := &Manager{dir: dir, client: &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		return nil
	}}, autoUpdate: true, sources: make(map[string]*sourceState)}
	for _, value := range trusted {
		if _, network, err := net.ParseCIDR(value); err == nil {
			m.trusted = append(m.trusted, network)
		} else if ip := net.ParseIP(value); ip != nil {
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			m.trusted = append(m.trusted, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	sources := append([]Source{{ID: BuiltInID, Type: "ip", URL: BuiltInURL, Format: "plain", Enabled: true}}, extra...)
	for _, src := range sources {
		if !idPattern.MatchString(src.ID) || src.ID != BuiltInID && src.ID == "" || src.ID == BuiltInID && (src.URL != BuiltInURL || src.Type != "ip") {
			return nil, fmt.Errorf("invalid blocklist source id %q", src.ID)
		}
		if src.ID != BuiltInID && (src.ID == BuiltInID || (src.Type != "ip" && src.Type != "domain") || !strings.HasPrefix(src.URL, "https://") || (src.Format != "" && src.Format != "auto" && src.Format != "plain" && src.Format != "cidr" && src.Format != "hosts") || (src.Format == "hosts" && src.Type != "ip") || ((src.Format == "cidr") && src.Type != "ip")) {
			return nil, fmt.Errorf("invalid blocklist source %q", src.ID)
		}
		if _, exists := m.sources[src.ID]; exists {
			return nil, fmt.Errorf("duplicate blocklist source %q", src.ID)
		}
		if src.Format == "" {
			src.Format = "auto"
		}
		state := &sourceState{source: src}
		if data, err := os.ReadFile(m.file(src.ID)); err == nil {
			state.items, state.skipped, _ = m.parse(src, data)
			state.last = m.readFreshness(src.ID)
		}
		m.sources[src.ID] = state
	}
	return m, nil
}

func (m *Manager) file(id string) string { return filepath.Join(m.dir, id+".txt") }

func (m *Manager) readFreshness(id string) time.Time {
	data, err := os.ReadFile(filepath.Join(m.dir, id+".last_updated"))
	if err != nil {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	return t
}

func (m *Manager) Update(ctx context.Context, force bool) error {
	m.updateMu.Lock()
	defer m.updateMu.Unlock()
	if !m.autoUpdate && m.started && !force {
		return nil
	}
	m.started = true
	var failures []string
	for id, state := range m.sources {
		m.mu.RLock()
		last := state.last
		hasUsableCopy := len(state.items) > 0
		m.mu.RUnlock()
		if !state.source.Enabled || !force && !m.autoUpdate && hasUsableCopy || !force && hasUsableCopy && !last.IsZero() && time.Since(last) < time.Hour {
			continue
		}
		if err := m.updateOne(ctx, id, state); err != nil {
			m.mu.Lock()
			state.err = err.Error()
			m.mu.Unlock()
			failures = append(failures, id+": "+err.Error())
			continue
		}
		data, err := os.ReadFile(m.file(id))
		if err != nil {
			m.mu.Lock()
			state.err = err.Error()
			m.mu.Unlock()
			failures = append(failures, id+": "+err.Error())
			continue
		}
		items, skipped, err := m.parse(state.source, data)
		if err != nil {
			m.mu.Lock()
			state.err = err.Error()
			m.mu.Unlock()
			failures = append(failures, id+": "+err.Error())
			continue
		}
		m.mu.Lock()
		state.items = items
		state.skipped = skipped
		state.last = m.readFreshness(id)
		state.err = ""
		m.mu.Unlock()
	}
	if len(failures) != 0 {
		return fmt.Errorf("blocklist update failures: %s", strings.Join(failures, "; "))
	}
	return nil
}

func (m *Manager) updateOne(ctx context.Context, id string, state *sourceState) error {
	u, err := url.Parse(state.source.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("invalid https source URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, state.source.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("source returned HTTP %d", resp.StatusCode)
	}
	wire, err := io.ReadAll(io.LimitReader(resp.Body, maxWire+1))
	if err != nil {
		return err
	}
	if len(wire) > maxWire {
		return fmt.Errorf("too_large")
	}
	data := wire
	if strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") || len(wire) > 2 && wire[0] == 0x1f && wire[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(wire))
		if err != nil {
			return fmt.Errorf("invalid gzip: %w", err)
		}
		data, err = io.ReadAll(io.LimitReader(zr, maxDecoded+1))
		closeErr := zr.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	if len(data) > maxDecoded {
		return fmt.Errorf("too_large")
	}
	items, _, err := m.parse(state.source, data)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return fmt.Errorf("source contains no valid entries")
	}
	if err := os.MkdirAll(m.dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(m.dir, ".blocklist-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	markerPath := filepath.Join(m.dir, id+".last_updated")
	markerTemp, err := os.CreateTemp(m.dir, ".blocklist-marker-*.tmp")
	if err != nil {
		return err
	}
	stamp := time.Now().UTC().Format(time.RFC3339)
	markerTempName := markerTemp.Name()
	defer func() { _ = os.Remove(markerTempName) }()
	if err = markerTemp.Chmod(0600); err == nil {
		_, err = markerTemp.WriteString(stamp + "\n")
	}
	if err == nil {
		err = markerTemp.Sync()
	}
	if closeErr := markerTemp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	dataPath := m.file(id)
	dataBackup, hadData, err := backupFile(m.dir, dataPath, ".blocklist-data-backup-*.tmp")
	if err != nil {
		return err
	}
	markerBackup, hadMarker, err := backupFile(m.dir, markerPath, ".blocklist-freshness-backup-*.tmp")
	if err != nil {
		if hadData {
			_ = os.Rename(dataBackup, dataPath)
		}
		return err
	}
	rollback := func() {
		_ = os.Remove(dataPath)
		_ = os.Remove(markerPath)
		if hadData {
			_ = os.Rename(dataBackup, dataPath)
		}
		if hadMarker {
			_ = os.Rename(markerBackup, markerPath)
		}
	}
	if err = os.Rename(tmpName, dataPath); err != nil {
		rollback()
		return err
	}
	if err = os.Rename(markerTempName, markerPath); err != nil {
		rollback()
		return err
	}
	if hadData {
		_ = os.Remove(dataBackup)
	}
	if hadMarker {
		_ = os.Remove(markerBackup)
	}
	return nil
}

func backupFile(dir, path, pattern string) (string, bool, error) {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	backup, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", false, err
	}
	backupPath := backup.Name()
	if err := backup.Close(); err != nil {
		_ = os.Remove(backupPath)
		return "", false, err
	}
	if err := os.Remove(backupPath); err != nil {
		return "", false, err
	}
	if err := os.Rename(path, backupPath); err != nil {
		return "", false, err
	}
	return backupPath, true, nil
}

func (m *Manager) parse(src Source, data []byte) ([]entry, int, error) {
	format := src.Format
	if format == "" || format == "auto" {
		format = "plain"
		for _, line := range bytes.Split(data, []byte("\n")) {
			fields := strings.Fields(string(line))
			if len(fields) > 1 && net.ParseIP(fields[0]) != nil {
				format = "hosts"
				break
			}
		}
	}
	items := make([]entry, 0)
	skipped := 0
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		value := fields[0]
		if format == "hosts" {
			if src.Type != "ip" || net.ParseIP(value) == nil {
				skipped++
				continue
			}
			_, network, _ := net.ParseCIDR(value + "/" + ipBits(value))
			if network == nil {
				ip := net.ParseIP(value)
				network = &net.IPNet{IP: ip, Mask: net.CIDRMask(len(ip)*8, len(ip)*8)}
			}
			if m.safeNetwork(network) {
				skipped++
				continue
			}
			items = append(items, entry{network: network})
			continue
		}
		if src.Type == "ip" {
			_, network, err := net.ParseCIDR(value)
			if err != nil {
				ip := net.ParseIP(value)
				if ip == nil {
					skipped++
					continue
				}
				bits := 128
				if ip.To4() != nil {
					bits = 32
				}
				network = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
			}
			if m.safeNetwork(network) {
				skipped++
				continue
			}
			items = append(items, entry{network: network})
		} else if domain, wild, ok := normalizeDomain(value); ok {
			items = append(items, entry{domain: domain, wild: wild})
		} else {
			skipped++
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, skipped, err
	}
	return items, skipped, nil
}

func ipBits(value string) string {
	if net.ParseIP(value).To4() != nil {
		return "32"
	}
	return "128"
}

func (m *Manager) safeNetwork(candidate *net.IPNet) bool {
	for _, value := range []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"} {
		_, network, _ := net.ParseCIDR(value)
		if overlaps(candidate, network) {
			return true
		}
	}
	for _, network := range m.trusted {
		if overlaps(candidate, network) {
			return true
		}
	}
	return false
}

func overlaps(a, b *net.IPNet) bool {
	return a.Contains(b.IP) || b.Contains(a.IP) || a.Contains(lastIP(b)) || b.Contains(lastIP(a))
}

func lastIP(network *net.IPNet) net.IP {
	ip := network.IP
	if len(network.Mask) == net.IPv4len {
		ip = ip.To4()
	}
	last := append(net.IP(nil), ip...)
	for i := range last {
		last[i] |= ^network.Mask[i]
	}
	return last
}

func normalizeDomain(value string) (string, bool, bool) {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Host == "" {
			return "", false, false
		}
		value = parsed.Host
	}
	if at := strings.LastIndexByte(value, '@'); at >= 0 {
		value = value[at+1:]
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
	}
	value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	wild := strings.HasPrefix(value, "*.")
	if wild {
		value = strings.TrimPrefix(value, "*.")
	}
	value, err := idna.Lookup.ToASCII(value)
	if err != nil {
		return "", false, false
	}
	if value == "" || net.ParseIP(value) != nil || strings.ContainsAny(value, ":/@?#[]") || len(value) > 253 {
		return "", false, false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false, false
		}
		for _, r := range label {
			valid := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-'
			if !valid {
				return "", false, false
			}
		}
	}
	if wild && !strings.Contains(value, ".") {
		return "", false, false
	}
	if wild {
		if suffix, _ := publicsuffix.PublicSuffix(value); suffix == value {
			return "", false, false
		}
	}
	return value, wild, true
}

func (m *Manager) IsBlockedIP(ip net.IP) bool {
	return m.BlockedIPSource(ip) != ""
}

func (m *Manager) BlockedIPSource(ip net.IP) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := make([]string, 0, len(m.sources))
	for id := range m.sources {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		src := m.sources[id]
		if !src.source.Enabled {
			continue
		}
		for _, item := range src.items {
			if item.network != nil && item.network.Contains(ip) {
				return id
			}
		}
	}
	return ""
}

func (m *Manager) IsBlockedDomain(host string) bool {
	return m.BlockedDomainSource(host) != ""
}

func (m *Manager) BlockedDomainSource(host string) string {
	name, _, ok := normalizeDomain(host)
	if !ok {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := make([]string, 0, len(m.sources))
	for id := range m.sources {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		src := m.sources[id]
		if !src.source.Enabled || src.source.Type != "domain" {
			continue
		}
		for _, item := range src.items {
			if name == item.domain || item.wild && strings.HasSuffix(name, "."+item.domain) {
				return id
			}
		}
	}
	return ""
}

func (m *Manager) Freshness() map[string]time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make(map[string]time.Time, len(m.sources))
	for id, src := range m.sources {
		result[id] = src.last
	}
	return result
}

func (m *Manager) Summary() Summary {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := Summary{Sources: make([]SummarySource, 0, len(m.sources))}
	for id, source := range m.sources {
		item := SummarySource{ID: id, RuleCount: len(source.items), Skipped: source.skipped}
		if !source.last.IsZero() {
			item.UpdatedAt = source.last.UTC().Format(time.RFC3339)
		}
		result.Sources = append(result.Sources, item)
		result.TotalRules += item.RuleCount
	}
	sort.Slice(result.Sources, func(i, j int) bool { return result.Sources[i].ID < result.Sources[j].ID })
	return result
}
