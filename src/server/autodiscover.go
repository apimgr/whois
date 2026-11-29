package server

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/apimgr/whois/src/common/constants"
)

// AutodiscoverResponse is the data document returned by GET /api/autodiscover.
type AutodiscoverResponse struct {
	Name          string                   `json:"name"`
	Version       string                   `json:"version"`
	API           AutodiscoverAPI          `json:"api"`
	URLs          []string                 `json:"urls"`
	Onion         string                   `json:"onion,omitempty"`
	I2P           string                   `json:"i2p,omitempty"`
	CLIVersions   map[string]CLIBinaryInfo `json:"cli_versions"`
	CLIMinVersion string                   `json:"cli_min_version,omitempty"`
}

type AutodiscoverAPI struct {
	CurrentVersion string `json:"current_version"`
}

// CLIBinaryInfo holds version and checksum for one operator-provisioned CLI binary.
type CLIBinaryInfo struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// handleAutodiscover handles the public, unversioned discovery endpoint.
func (s *Server) handleAutodiscover(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		SendError(w, ErrMethodNotAllowed, "method not allowed")
		return
	}

	var onionAddress, i2pAddress string
	if s.config.Tor.Expose {
		if service := s.currentTor(); service != nil {
			onionAddress = service.OnionAddress()
		}
	}
	if s.config.I2P.Expose {
		if service := s.currentI2P(); service != nil {
			i2pAddress = service.Address()
		}
	}

	urls := []string{}
	if !isTorRequest(r) {
		urls = s.autodiscoverURLs(r)
	}

	resp := AutodiscoverResponse{
		Name:          constants.InternalName,
		Version:       Version,
		API:           AutodiscoverAPI{CurrentVersion: s.config.APIVersion},
		URLs:          urls,
		Onion:         onionAddress,
		I2P:           i2pAddress,
		CLIVersions:   s.cliBinaryVersions(),
		CLIMinVersion: s.config.Update.CLIMinVersion,
	}
	SendSuccess(w, resp)
}

func isTorRequest(r *http.Request) bool {
	if _, ok := torRequestIdentity(r); ok {
		return true
	}
	host := r.Host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	return strings.HasSuffix(strings.ToLower(host), ".onion")
}

func (s *Server) autodiscoverURLs(r *http.Request) []string {
	proto, host, port := s.GetURLVars(r)
	if proto == "" {
		proto = "http"
	}
	if host == "" {
		host = s.config.FQDN
	}
	var urls []string
	if host != "" {
		if port != "" {
			host = net.JoinHostPort(host, port)
		}
		urls = append(urls, proto+"://"+host)
	}
	for _, configured := range strings.FieldsFunc(os.Getenv("DOMAIN"), func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' }) {
		origin := normalizeOrigin(configured, proto)
		if origin != "" {
			urls = append(urls, origin)
		}
	}
	peerHost, _, _ := net.SplitHostPort(r.RemoteAddr)
	if isTrustedPeer(peerHost, s.config.TrustedProxies.Additional) {
		forwardedProto := proto
		if value := strings.TrimSpace(strings.SplitN(r.Header.Get("X-Forwarded-Proto"), ",", 2)[0]); value == "http" || value == "https" {
			forwardedProto = value
		}
		for _, forwardedHost := range strings.Split(r.Header.Get("X-Forwarded-Host"), ",") {
			if origin := normalizeOrigin(forwardedProto+"://"+strings.TrimSpace(forwardedHost), forwardedProto); origin != "" {
				urls = append(urls, origin)
			}
		}
	}
	return uniqueStrings(urls)
}

func (s *Server) cliBinaryVersions() map[string]CLIBinaryInfo {
	dir := s.config.CLI.BinaryDownload.Dir
	if dir == "" {
		dir = filepath.Join(s.config.DataDir, "cli")
	}
	stamp := cliBinaryDirectoryStamp(dir)
	s.cliBinaryCacheMu.RLock()
	if s.cliBinaryCacheDir == dir && s.cliBinaryCacheStamp == stamp && s.cliBinaryCache != nil {
		versions := cloneCLIBinaryVersions(s.cliBinaryCache)
		s.cliBinaryCacheMu.RUnlock()
		return versions
	}
	s.cliBinaryCacheMu.RUnlock()
	return s.refreshCLIBinaryVersionsAt(dir, stamp)
}

func (s *Server) refreshCLIBinaryVersions() {
	dir := s.config.CLI.BinaryDownload.Dir
	if dir == "" {
		dir = filepath.Join(s.config.DataDir, "cli")
	}
	_ = s.refreshCLIBinaryVersionsAt(dir, cliBinaryDirectoryStamp(dir))
}

func (s *Server) refreshCLIBinaryVersionsAt(dir, stamp string) map[string]CLIBinaryInfo {
	s.cliBinaryCacheMu.Lock()
	defer s.cliBinaryCacheMu.Unlock()
	if s.cliBinaryCacheDir == dir && s.cliBinaryCacheStamp == stamp && s.cliBinaryCache != nil {
		return cloneCLIBinaryVersions(s.cliBinaryCache)
	}
	versions := readCLIBinaryVersions(dir)
	s.cliBinaryCacheDir = dir
	s.cliBinaryCacheStamp = stamp
	s.cliBinaryCache = versions
	return cloneCLIBinaryVersions(versions)
}

func readCLIBinaryVersions(dir string) map[string]CLIBinaryInfo {
	versions := make(map[string]CLIBinaryInfo)
	versionData, err := os.ReadFile(filepath.Join(dir, "version.txt"))
	if err != nil {
		return versions
	}
	version := strings.TrimSpace(string(versionData))
	if version == "" {
		return versions
	}
	checksumFile, err := os.Open(filepath.Join(dir, "sha256.txt"))
	if err != nil {
		return versions
	}
	checksums := make(map[string]string)
	scanner := bufio.NewScanner(checksumFile)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 {
			checksums[filepath.Base(fields[len(fields)-1])] = strings.ToLower(fields[0])
		}
	}
	_ = checksumFile.Close()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return versions
	}
	prefix := constants.InternalName + "-cli-"
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 || entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		fileInfo, infoErr := entry.Info()
		if infoErr != nil || !fileInfo.Mode().IsRegular() {
			continue
		}
		platform := strings.TrimPrefix(entry.Name(), prefix)
		platform = strings.TrimSuffix(platform, ".exe")
		content, readErr := os.ReadFile(filepath.Join(dir, entry.Name()))
		if readErr != nil {
			continue
		}
		digest := sha256.Sum256(content)
		actual := hex.EncodeToString(digest[:])
		if expected := checksums[entry.Name()]; expected != actual {
			log.Printf("WARN: CLI binary checksum mismatch; not publishing %s", entry.Name())
			continue
		}
		versions[platform] = CLIBinaryInfo{Version: version, SHA256: actual}
	}
	return versions
}

func cliBinaryDirectoryStamp(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "missing"
	}
	var stamp strings.Builder
	for _, entry := range entries {
		name := entry.Name()
		if name != "version.txt" && name != "sha256.txt" && !strings.HasPrefix(name, constants.InternalName+"-cli-") {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			stamp.WriteString(name + "\x00unavailable\n")
			continue
		}
		fmt.Fprintf(&stamp, "%s\x00%d\x00%d\x00%o\n", name, info.Size(), info.ModTime().UnixNano(), info.Mode())
	}
	return stamp.String()
}

func cloneCLIBinaryVersions(versions map[string]CLIBinaryInfo) map[string]CLIBinaryInfo {
	cloned := make(map[string]CLIBinaryInfo, len(versions))
	for platform, info := range versions {
		cloned[platform] = info
	}
	return cloned
}

func normalizeOrigin(value, fallbackScheme string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if !strings.Contains(value, "://") {
		value = fallbackScheme + "://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if _, found := seen[value]; found {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}
