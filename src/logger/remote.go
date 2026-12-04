package logger

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type RemoteConfig struct {
	IncludeDebug bool
	Hostname     string
	Loki         LokiConfig
	Syslog       SyslogConfig
}

type LokiConfig struct {
	Enabled, ForwardDebug bool
	PushURL, TenantID     string
	AuthType              string
	BearerToken           string
	Username, Password    string
	Labels                map[string]string
	BatchSize             int
	FlushInterval         time.Duration
	QueueCapacity         int
}

type SyslogConfig struct {
	Enabled, ForwardDebug bool
	Address, Transport    string
	AppName, Facility     string
	VerifyPeer            bool
	CAFile                string
	ClientCertFile        string
	ClientKeyFile         string
	QueueCapacity         int
}

type remoteEvent struct {
	stream string
	level  string
	time   time.Time
	line   string
}

type remoteDispatcher struct {
	cfg         RemoteConfig
	loki        chan remoteEvent
	syslog      chan remoteEvent
	stop        chan struct{}
	done        sync.WaitGroup
	dropped     atomic.Uint64
	reported    atomic.Uint64
	secrets     []string
	dropMu      sync.Mutex
	lastDrop    map[string]time.Time
	lastFailure map[string]time.Time
	closeOnce   sync.Once
}

func newRemoteDispatcher(cfg RemoteConfig, secrets []string) (*remoteDispatcher, error) {
	d := &remoteDispatcher{cfg: cfg, stop: make(chan struct{}), secrets: nonemptySecrets(secrets), lastDrop: make(map[string]time.Time), lastFailure: make(map[string]time.Time)}
	if cfg.Loki.Enabled {
		if err := validateLokiConfig(cfg.Loki); err != nil {
			return nil, err
		}
		capacity := cfg.Loki.QueueCapacity
		if capacity <= 0 {
			capacity = 10000
		}
		d.loki = make(chan remoteEvent, capacity)
		d.done.Add(1)
		go d.runLoki()
	}
	if cfg.Syslog.Enabled {
		if err := validateSyslogConfig(cfg.Syslog); err != nil {
			close(d.stop)
			d.done.Wait()
			return nil, err
		}
		capacity := cfg.Syslog.QueueCapacity
		if capacity <= 0 {
			capacity = 10000
		}
		d.syslog = make(chan remoteEvent, capacity)
		d.done.Add(1)
		go d.runSyslog()
	}
	return d, nil
}

func nonemptySecrets(values []string) []string {
	result := values[:0]
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			result = append(result, value)
		}
	}
	return result
}

func remoteLogLine(record slog.Record, message string, args []any) string {
	var builder strings.Builder
	builder.WriteString(record.Time.UTC().Format(time.RFC3339Nano))
	builder.WriteByte(' ')
	builder.WriteString(strings.ToUpper(record.Level.String()))
	builder.WriteByte(' ')
	builder.WriteString(message)
	for i := 0; i+1 < len(args); i += 2 {
		key := fmt.Sprint(args[i])
		value := fmt.Sprint(args[i+1])
		builder.WriteByte(' ')
		builder.WriteString(key)
		builder.WriteByte('=')
		builder.WriteString(strconv.Quote(value))
	}
	return builder.String()
}

func validateLokiConfig(cfg LokiConfig) error {
	u, err := url.Parse(cfg.PushURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") || !strings.HasSuffix(strings.TrimSuffix(u.Path, "/"), "/loki/api/v1/push") {
		return errors.New("logger: enabled Loki sink requires a valid push URL ending in /loki/api/v1/push")
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsPrivate() && !ip.IsLoopback() {
			return errors.New("logger: HTTP Loki push URLs must use a private or loopback IP")
		}
	}
	switch cfg.AuthType {
	case "", "none", "bearer":
		if cfg.AuthType == "bearer" && cfg.BearerToken == "" {
			return errors.New("logger: Loki bearer authentication requires a token")
		}
	case "basic":
		if cfg.Username == "" || cfg.Password == "" {
			return errors.New("logger: Loki basic authentication requires a username and password")
		}
	default:
		return errors.New("logger: Loki authentication type must be none, bearer, or basic")
	}
	return nil
}

func validateSyslogConfig(cfg SyslogConfig) error {
	if strings.TrimSpace(cfg.Address) == "" {
		return errors.New("logger: enabled syslog sink requires an address")
	}
	switch cfg.Transport {
	case "", "udp", "tcp", "tls":
	default:
		return errors.New("logger: syslog transport must be udp, tcp, or tls")
	}
	if cfg.Transport == "tls" {
		if cfg.ClientCertFile == "" != (cfg.ClientKeyFile == "") {
			return errors.New("logger: syslog client certificate and key must be configured together")
		}
	}
	return nil
}

func (d *remoteDispatcher) submit(stream, level string, at time.Time, line string) {
	if d == nil {
		return
	}
	if stream == "debug" && !d.cfg.IncludeDebug {
		return
	}
	for _, secret := range d.secrets {
		line = strings.ReplaceAll(line, secret, "xxxxx")
	}
	event := remoteEvent{stream: stream, level: level, time: at.UTC(), line: strings.TrimRight(line, "\r\n")}
	if d.loki != nil && (stream != "debug" || d.cfg.Loki.ForwardDebug) {
		select {
		case d.loki <- event:
		default:
			d.drop("Loki")
		}
	}
	if d.syslog != nil && (stream != "debug" || d.cfg.Syslog.ForwardDebug) {
		select {
		case d.syslog <- event:
		default:
			d.drop("syslog")
		}
	}
}

func (d *remoteDispatcher) drop(sink string) {
	d.dropped.Add(1)
	d.dropMu.Lock()
	defer d.dropMu.Unlock()
	now := time.Now()
	if previous := d.lastDrop[sink]; now.Sub(previous) < time.Minute {
		return
	}
	d.lastDrop[sink] = now
	log.Printf("WARN: remote %s log queue is full; newest event dropped", sink)
}

func (d *remoteDispatcher) Dropped() uint64 {
	if d == nil {
		return 0
	}
	return d.dropped.Load()
}

func (d *remoteDispatcher) TakeDropped() uint64 {
	if d == nil {
		return 0
	}
	current := d.dropped.Load()
	previous := d.reported.Swap(current)
	return current - previous
}

func (d *remoteDispatcher) reportFailure(sink string) {
	d.dropMu.Lock()
	defer d.dropMu.Unlock()
	now := time.Now()
	if previous := d.lastFailure[sink]; now.Sub(previous) < time.Minute {
		return
	}
	d.lastFailure[sink] = now
	log.Printf("WARN: remote %s log delivery failed", sink)
}

func (d *remoteDispatcher) Close() {
	if d == nil {
		return
	}
	d.closeOnce.Do(func() {
		close(d.stop)
		d.done.Wait()
	})
}

func (d *remoteDispatcher) runLoki() {
	defer d.done.Done()
	cfg := d.cfg.Loki
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = 1000
	}
	interval := cfg.FlushInterval
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	batch := make([]remoteEvent, 0, batchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := d.sendLoki(batch); err != nil {
			d.reportFailure("Loki")
		}
		batch = batch[:0]
	}
	for {
		select {
		case event := <-d.loki:
			batch = append(batch, event)
			if len(batch) >= batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-d.stop:
			for {
				select {
				case event := <-d.loki:
					batch = append(batch, event)
					if len(batch) >= batchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (d *remoteDispatcher) sendLoki(events []remoteEvent) error {
	streams := map[string]map[string]any{}
	labels := make(map[string]string, len(d.cfg.Loki.Labels)+1)
	for key, value := range d.cfg.Loki.Labels {
		labels[key] = value
	}
	for _, event := range events {
		key := event.level
		stream, ok := streams[key]
		if !ok {
			stream = map[string]any{"stream": labels, "values": make([][2]string, 0)}
			streamLabels := make(map[string]string, len(labels)+1)
			for label, value := range labels {
				streamLabels[label] = value
			}
			streamLabels["level"] = event.level
			stream["stream"] = streamLabels
			streams[key] = stream
		}
		values := stream["values"].([][2]string)
		values = append(values, [2]string{strconv.FormatInt(event.time.UnixNano(), 10), event.line})
		stream["values"] = values
	}
	body, err := json.Marshal(map[string]any{"streams": streamsToSlice(streams)})
	if err != nil {
		return errors.New("encode Loki batch")
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	var response *http.Response
	for attempt := 0; attempt < 5; attempt++ {
		request, requestErr := http.NewRequest(http.MethodPost, d.cfg.Loki.PushURL, bytes.NewReader(body))
		if requestErr != nil {
			return errors.New("create Loki request")
		}
		request.Header.Set("Content-Type", "application/json")
		if d.cfg.Loki.TenantID != "" {
			request.Header.Set("X-Scope-OrgID", d.cfg.Loki.TenantID)
		}
		switch d.cfg.Loki.AuthType {
		case "bearer":
			request.Header.Set("Authorization", "Bearer "+d.cfg.Loki.BearerToken)
		case "basic":
			request.SetBasicAuth(d.cfg.Loki.Username, d.cfg.Loki.Password)
		}
		response, err = client.Do(request)
		if err == nil && response.StatusCode >= 200 && response.StatusCode < 300 {
			_ = response.Body.Close()
			return nil
		}
		if response != nil {
			status := response.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
			_ = response.Body.Close()
			if status < 500 && status != http.StatusTooManyRequests && status != http.StatusRequestTimeout {
				return fmt.Errorf("loki returned HTTP %d", status)
			}
		}
		if attempt < 4 {
			time.Sleep(time.Duration(1<<attempt) * time.Second)
		}
	}
	return errors.New("loki request failed after retries")
}

func streamsToSlice(streams map[string]map[string]any) []map[string]any {
	keys := make([]string, 0, len(streams))
	for key := range streams {
		keys = append(keys, key)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	result := make([]map[string]any, 0, len(keys))
	for _, key := range keys {
		result = append(result, streams[key])
	}
	return result
}

func (d *remoteDispatcher) runSyslog() {
	defer d.done.Done()
	for {
		select {
		case event := <-d.syslog:
			if err := d.retrySyslog(event); err != nil {
				d.reportFailure("syslog")
			}
		case <-d.stop:
			for {
				select {
				case event := <-d.syslog:
					if err := d.retrySyslog(event); err != nil {
						d.reportFailure("syslog")
					}
				default:
					return
				}
			}
		}
	}
}

func (d *remoteDispatcher) retrySyslog(event remoteEvent) error {
	for attempt := 0; attempt < 5; attempt++ {
		if err := d.sendSyslog(event); err == nil {
			return nil
		}
		if attempt < 4 {
			time.Sleep(time.Duration(1<<attempt) * time.Second)
		}
	}
	return errors.New("syslog request failed after retries")
}

func (d *remoteDispatcher) sendSyslog(event remoteEvent) error {
	cfg := d.cfg.Syslog
	transport := cfg.Transport
	if transport == "" {
		transport = "udp"
	}
	address := cfg.Address
	if _, _, err := net.SplitHostPort(address); err != nil {
		port := "514"
		if transport == "tls" {
			port = "6514"
		}
		address = net.JoinHostPort(strings.Trim(address, "[]"), port)
	}
	conn, err := dialSyslog(transport, address, cfg)
	if err != nil {
		return errors.New("connect to remote syslog")
	}
	defer func() { _ = conn.Close() }()
	pri := syslogFacility(cfg.Facility)*8 + syslogSeverity(event.level)
	host := d.cfg.Hostname
	if host == "" {
		host, _ = os.Hostname()
	}
	app := cfg.AppName
	if app == "" {
		app = "caswhois"
	}
	messageID := "APP"
	if event.stream == "security" || event.stream == "audit" {
		messageID = strings.ToUpper(event.stream)
	}
	line := fmt.Sprintf("<%d>1 %s %s %s %d %s - %s", pri, event.time.Format(time.RFC3339Nano), syslogToken(host), syslogToken(app), os.Getpid(), messageID, syslogEscape(event.line))
	if transport == "tcp" || transport == "tls" {
		line = strconv.Itoa(len(line)) + " " + line
	}
	_, err = io.WriteString(conn, line)
	return err
}

func dialSyslog(transport, address string, cfg SyslogConfig) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if transport != "tls" {
		return dialer.Dial(transport, address)
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, InsecureSkipVerify: !cfg.VerifyPeer}
	if cfg.VerifyPeer && cfg.CAFile != "" {
		pem, err := os.ReadFile(filepath.Clean(cfg.CAFile))
		if err != nil {
			return nil, err
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid syslog CA file")
		}
		tlsConfig.RootCAs = roots
	}
	if cfg.ClientCertFile != "" {
		if info, err := os.Stat(cfg.ClientKeyFile); err != nil || info.Mode().Perm() != 0600 {
			return nil, errors.New("syslog client key must have mode 0600")
		}
		certificate, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
		if err != nil {
			return nil, err
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	return tls.DialWithDialer(dialer, "tcp", address, tlsConfig)
}

func syslogFacility(value string) int {
	switch strings.ToLower(value) {
	case "kern":
		return 0
	case "user":
		return 1
	case "mail":
		return 2
	case "daemon":
		return 3
	case "auth":
		return 4
	case "syslog":
		return 5
	case "lpr":
		return 6
	case "news":
		return 7
	case "uucp":
		return 8
	case "clock":
		return 9
	case "authpriv":
		return 10
	case "ftp":
		return 11
	case "ntp":
		return 12
	case "audit":
		return 13
	case "alert":
		return 14
	case "clock2":
		return 15
	case "local0":
		return 16
	case "local1":
		return 17
	case "local2":
		return 18
	case "local3":
		return 19
	case "local4":
		return 20
	case "local5":
		return 21
	case "local6":
		return 22
	case "local7":
		return 23
	default:
		return 1
	}
}

func syslogSeverity(level string) int {
	switch strings.ToLower(level) {
	case "error", "fatal", "critical":
		return 3
	case "warn", "warning":
		return 4
	case "debug", "trace":
		return 7
	default:
		return 6
	}
}

func syslogToken(value string) string {
	if value == "" || value == "-" {
		return "-"
	}
	return strings.Map(func(r rune) rune {
		if r <= 32 || r >= 127 || strings.ContainsRune("\"=]", r) {
			return '_'
		}
		return r
	}, value)
}

func syslogEscape(value string) string {
	return strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\n", "\\n", "\r", "\\r").Replace(value)
}
