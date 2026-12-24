package config

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/apimgr/whois/src/security"
	"gopkg.in/yaml.v3"
)

const DNSUpdateTSIGFileKey = "DNSUPDATE_TSIG_FILE"

var (
	bindTSIGKeyPattern   = regexp.MustCompile(`(?s)^\s*key\s+"?([^"\s]+)"?\s*\{(.*)\}\s*;?\s*$`)
	bindTSIGFieldPattern = regexp.MustCompile(`(?i)\b(algorithm|secret)\s+"?([^";\s]+)"?\s*;`)
)

func resolveDNSKeyFile(configDir, configured string) (string, error) {
	if configured == "" {
		return "", nil
	}
	if filepath.IsAbs(configured) {
		return filepath.Clean(configured), nil
	}
	root := filepath.Join(configDir, "ssl")
	path := filepath.Clean(filepath.Join(root, configured))
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("path_invalid")
	}
	return path, nil
}

func ReadDNSCredentialKeyFile(configDir, configured string) (map[string]string, string, error) {
	path, err := resolveDNSKeyFile(configDir, configured)
	if err != nil {
		return nil, configured, err
	}
	if path == "" {
		return nil, "", nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, path, errors.New("unreadable")
	}
	if !info.Mode().IsRegular() {
		return nil, path, errors.New("not_regular")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, path, errors.New("unreadable")
	}
	defer func() { _ = file.Close() }()
	openedInfo, err := file.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return nil, path, errors.New("not_regular")
	}
	if info.Mode().Perm()&0044 != 0 {
		log.Printf("WARN: DNSUPDATE_TSIG_FILE %s is readable by group or others", path)
	}
	data, err := io.ReadAll(io.LimitReader(file, 32769))
	if err != nil {
		return nil, path, errors.New("unreadable")
	}
	if len(data) > 32768 {
		return nil, path, errors.New("too_large")
	}
	values, err := parseDNSCredentialKeyFile(string(data))
	if err != nil {
		return nil, path, errors.New("invalid")
	}
	return values, path, nil
}

func parseDNSCredentialKeyFile(data string) (map[string]string, error) {
	if strings.HasPrefix(strings.TrimSpace(data), "key ") {
		return parseBINDTSIGKey(data)
	}
	return parseCertbotDNSCredentials(data)
}

func parseBINDTSIGKey(data string) (map[string]string, error) {
	match := bindTSIGKeyPattern.FindStringSubmatch(data)
	if match == nil {
		return nil, errors.New("invalid BIND TSIG key")
	}
	fields := make(map[string]string, 2)
	for _, field := range bindTSIGFieldPattern.FindAllStringSubmatch(match[2], -1) {
		key := strings.ToLower(field[1])
		if _, exists := fields[key]; exists {
			return nil, errors.New("duplicate BIND TSIG field")
		}
		fields[key] = field[2]
	}
	algorithm, err := normalizeDNSUpdateAlgorithm(fields["algorithm"])
	if err != nil || fields["secret"] == "" || !validDNSSecret(fields["secret"]) {
		return nil, errors.New("invalid BIND TSIG credentials")
	}
	return map[string]string{
		"DNSUPDATE_TSIG_KEY":       match[1],
		"DNSUPDATE_TSIG_SECRET":    fields["secret"],
		"DNSUPDATE_TSIG_ALGORITHM": algorithm,
	}, nil
}

func parseCertbotDNSCredentials(data string) (map[string]string, error) {
	values := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("invalid certbot credentials line")
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "\"") && strings.HasSuffix(value, "\"") && len(value) >= 2 {
			value = value[1 : len(value)-1]
		}
		if !strings.HasPrefix(name, "dns_rfc2136_") || name == "dns_rfc2136_sign_query" {
			continue
		}
		if _, exists := values[name]; exists {
			return nil, errors.New("duplicate certbot credentials key")
		}
		values[name] = value
	}
	if scanner.Err() != nil {
		return nil, scanner.Err()
	}
	server, name, secret := values["dns_rfc2136_server"], values["dns_rfc2136_name"], values["dns_rfc2136_secret"]
	if server == "" || name == "" || secret == "" || !validDNSSecret(secret) {
		return nil, errors.New("required certbot credentials are missing")
	}
	port := 53
	if rawPort := values["dns_rfc2136_port"]; rawPort != "" {
		parsedPort, err := strconv.Atoi(rawPort)
		if err != nil || parsedPort < 1 || parsedPort > 65535 {
			return nil, errors.New("invalid certbot DNS port")
		}
		port = parsedPort
	}
	algorithmValue, exists := values["dns_rfc2136_algorithm"]
	if !exists {
		return nil, errors.New("certbot default MD5 algorithm is unsupported")
	}
	algorithm, err := normalizeDNSUpdateAlgorithm(algorithmValue)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"DNSUPDATE_NAMESERVER":     net.JoinHostPort(strings.Trim(server, "[]"), strconv.Itoa(port)),
		"DNSUPDATE_TSIG_KEY":       name,
		"DNSUPDATE_TSIG_SECRET":    secret,
		"DNSUPDATE_TSIG_ALGORITHM": algorithm,
	}, nil
}

func normalizeDNSUpdateAlgorithm(value string) (string, error) {
	algorithm := strings.ToLower(strings.TrimSpace(value))
	algorithm = strings.TrimSuffix(algorithm, ".")
	allowed := map[string]bool{
		"hmac-sha1": true, "hmac-sha224": true, "hmac-sha256": true,
		"hmac-sha384": true, "hmac-sha512": true,
	}
	if !allowed[algorithm] {
		return "", errors.New("unsupported TSIG algorithm")
	}
	return algorithm + ".", nil
}

func validDNSSecret(value string) bool {
	decoded, err := base64.StdEncoding.DecodeString(value)
	return err == nil && len(decoded) > 0
}

func applyDNSCredentialImport(cfg *ServerConfig, imported map[string]string) []string {
	if cfg == nil || len(imported) == 0 {
		return nil
	}
	if cfg.TLS.LetsEncrypt.DNSCredentials == nil {
		cfg.TLS.LetsEncrypt.DNSCredentials = make(map[string]string)
	}
	keys := make([]string, 0, len(imported))
	for key, value := range imported {
		if key == "DNSUPDATE_NAMESERVER" && cfg.TLS.LetsEncrypt.DNSCredentials[key] != "" {
			continue
		}
		if value == "" {
			continue
		}
		cfg.TLS.LetsEncrypt.DNSCredentials[key] = value
		keys = append(keys, key)
	}
	return keys
}

func ApplyDNSCredentialImport(cfg *ServerConfig, imported map[string]string) []string {
	return applyDNSCredentialImport(cfg, imported)
}

func PersistDNSCredentialImport(configDir string, cfg *ServerConfig, keys []string) error {
	if cfg == nil || len(keys) == 0 {
		return nil
	}
	path := filepath.Join(configDir, "secrets.yml")
	root := make(map[string]any)
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &root); err != nil {
			return fmt.Errorf("parse secrets.yml")
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read secrets.yml")
	}
	server := ensureMap(root["server"])
	ssl := ensureMap(server["ssl"])
	letsencrypt := ensureMap(ssl["letsencrypt"])
	credentials := ensureMap(letsencrypt["dns_credentials"])
	key, err := decodeEncryptionKey(cfg.Security.EncryptionKey)
	if err != nil {
		return err
	}
	for name, value := range cfg.TLS.LetsEncrypt.DNSCredentials {
		if name == DNSUpdateTSIGFileKey || value == "" {
			continue
		}
		if existing, ok := credentials[name].(string); ok && strings.HasPrefix(existing, "enc:v1:") {
			if previous, decryptErr := security.DecryptAESGCM(key, existing); decryptErr == nil && previous == value {
				continue
			}
		}
		encrypted, err := security.EncryptAESGCM(key, value)
		if err != nil {
			return fmt.Errorf("encrypt DNS credential %s: %w", name, err)
		}
		credentials[name] = encrypted
	}
	if len(credentials) > 0 {
		letsencrypt["dns_credentials"] = credentials
	} else {
		delete(letsencrypt, "dns_credentials")
	}
	if len(letsencrypt) > 0 {
		ssl["letsencrypt"] = letsencrypt
	} else {
		delete(ssl, "letsencrypt")
	}
	if len(ssl) > 0 {
		server["ssl"] = ssl
	} else {
		delete(server, "ssl")
	}
	if len(server) > 0 {
		root["server"] = server
	} else {
		delete(root, "server")
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode DNS credential settings")
	}
	return atomicPrivateWrite(path, data)
}

func normalizeDNSCredentialSecrets(configDir string, cfg *ServerConfig) error {
	if cfg == nil || len(cfg.TLS.LetsEncrypt.DNSCredentials) == 0 {
		return nil
	}
	key, keyErr := decodeEncryptionKey(cfg.Security.EncryptionKey)
	if keyErr != nil {
		return keyErr
	}
	var plaintextKeys []string
	for name, value := range cfg.TLS.LetsEncrypt.DNSCredentials {
		if name == DNSUpdateTSIGFileKey || value == "" {
			continue
		}
		if strings.HasPrefix(value, "enc:v1:") {
			decrypted, err := security.DecryptAESGCM(key, value)
			if err != nil {
				log.Printf("ERROR: DNS credential %s cannot be decrypted", name)
				delete(cfg.TLS.LetsEncrypt.DNSCredentials, name)
				continue
			}
			cfg.TLS.LetsEncrypt.DNSCredentials[name] = decrypted
			continue
		}
		plaintextKeys = append(plaintextKeys, name)
	}
	if len(plaintextKeys) > 0 {
		return PersistDNSCredentialImport(configDir, cfg, plaintextKeys)
	}
	return nil
}

func decodeEncryptionKey(encoded string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, errors.New("DNS credential encryption key is unavailable")
	}
	return key, nil
}

func encryptDNSCredentialSecretMap(root map[string]any, encodedKey string) error {
	base := root
	if _, hasCanonicalTLS := root["ssl"]; !hasCanonicalTLS {
		if nested := ensureMap(root["server"]); len(nested) > 0 {
			base = nested
		}
	}
	ssl := ensureMap(base["ssl"])
	letsencrypt := ensureMap(ssl["letsencrypt"])
	credentials := ensureMap(letsencrypt["dns_credentials"])
	if len(credentials) == 0 {
		return nil
	}
	key, err := decodeEncryptionKey(encodedKey)
	if err != nil {
		return err
	}
	for name, raw := range credentials {
		if name == DNSUpdateTSIGFileKey {
			delete(credentials, name)
			continue
		}
		value, ok := raw.(string)
		if !ok || value == "" || strings.HasPrefix(value, "enc:v1:") {
			continue
		}
		encrypted, err := security.EncryptAESGCM(key, value)
		if err != nil {
			return fmt.Errorf("encrypt DNS credential %s: %w", name, err)
		}
		credentials[name] = encrypted
	}
	if len(credentials) == 0 {
		delete(letsencrypt, "dns_credentials")
	} else {
		letsencrypt["dns_credentials"] = credentials
	}
	ssl["letsencrypt"] = letsencrypt
	base["ssl"] = ssl
	return nil
}
