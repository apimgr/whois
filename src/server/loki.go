package server

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/whois/src/common/constants"
)

var lokiSecretPattern = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*(?:bearer\s+)?|bearer\s+|(?:token|password|secret|api[_-]?key)\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;]+)`)
var lokiTimePattern = regexp.MustCompile(`(?:^|\s)time=("[^"]+"|[^\s]+)`)

type lokiStream struct {
	Stream map[string]string `json:"stream"`
	Values [][2]string       `json:"values"`
}

func (s *Server) lokiStreams() map[string]any {
	maxEntries := s.config.Metrics.Loki.MaxEntries
	if maxEntries <= 0 {
		maxEntries = 1000
	}
	if maxEntries > 10000 {
		maxEntries = 10000
	}
	maxAge := time.Hour
	if parsed, err := time.ParseDuration(s.config.Metrics.Loki.MaxAge); err == nil && parsed > 0 {
		maxAge = parsed
	}
	file, err := os.Open(filepath.Join(s.config.GetLogDir(), "app.log"))
	if err != nil {
		return map[string]any{"streams": []lokiStream{}}
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return map[string]any{"streams": []lokiStream{}}
	}
	const maxRead = int64(8 << 20)
	start := info.Size() - maxRead
	if start < 0 {
		start = 0
	}
	if _, err = file.Seek(start, 0); err != nil {
		return map[string]any{"streams": []lokiStream{}}
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	lines := make([]string, 0, maxEntries)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		lines = append(lines, line)
		if len(lines) > maxEntries {
			lines = lines[1:]
		}
	}
	values := make([][2]string, 0, len(lines))
	cutoff := time.Now().Add(-maxAge)
	for _, line := range lines {
		ts := time.Now()
		if match := lokiTimePattern.FindStringSubmatch(line); len(match) == 2 {
			stamp := strings.Trim(match[1], `"`)
			if parsed, parseErr := time.Parse(time.RFC3339Nano, stamp); parseErr == nil {
				ts = parsed
			}
		}
		if ts.Before(cutoff) {
			continue
		}
		safeLine := lokiSecretPattern.ReplaceAllString(line, `${1}xxxxx`)
		values = append(values, [2]string{strconv.FormatInt(ts.UnixNano(), 10), safeLine})
	}
	streams := []lokiStream{}
	if len(values) > 0 {
		streams = append(streams, lokiStream{Stream: map[string]string{"service": constants.InternalName, "source": "app.log"}, Values: values})
	}
	return map[string]any{"streams": streams}
}
