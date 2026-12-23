package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadDNSCredentialKeyFileFormats(t *testing.T) {
	dir := t.TempDir()
	sslDir := filepath.Join(dir, "ssl")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	secret := base64.StdEncoding.EncodeToString([]byte("test-tsig-secret"))
	bind := "key \"acme.example.\" { algorithm hmac-sha512.; secret \"" + secret + "\"; };\n"
	bindPath := filepath.Join(sslDir, "bind.key")
	if err := os.WriteFile(bindPath, []byte(bind), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(bindPath)
	if err != nil {
		t.Fatal(err)
	}
	got, path, err := ReadDNSCredentialKeyFile(dir, "bind.key")
	if err != nil {
		t.Fatalf("read BIND key file: %v", err)
	}
	if path != bindPath || got["DNSUPDATE_TSIG_KEY"] != "acme.example." || got["DNSUPDATE_TSIG_SECRET"] != secret || got["DNSUPDATE_TSIG_ALGORITHM"] != "hmac-sha512." {
		t.Fatalf("BIND import = %#v at %q", got, path)
	}
	after, err := os.ReadFile(bindPath)
	if err != nil || string(after) != string(before) {
		t.Fatalf("BIND key file changed during read: %v", err)
	}

	certbot := "# certbot RFC 2136 credentials\n" +
		"dns_rfc2136_server = ns.example.net\n" +
		"dns_rfc2136_name = acme.example.\n" +
		"dns_rfc2136_secret = " + secret + "\n" +
		"dns_rfc2136_algorithm = HMAC-SHA512\n"
	got, err = parseCertbotDNSCredentials(certbot)
	if err != nil {
		t.Fatalf("parse certbot credentials: %v", err)
	}
	if got["DNSUPDATE_NAMESERVER"] != "ns.example.net:53" || got["DNSUPDATE_TSIG_ALGORITHM"] != "hmac-sha512." {
		t.Fatalf("certbot import = %#v", got)
	}
	if _, err := parseCertbotDNSCredentials(strings.Replace(certbot, "dns_rfc2136_algorithm = HMAC-SHA512\n", "", 1)); err == nil {
		t.Fatal("certbot's unsupported default MD5 algorithm was accepted")
	}
}

func TestDNSCredentialSettingsEncryptAndReload(t *testing.T) {
	dir := t.TempDir()
	cfg, err := LoadServerConfig(dir)
	if err != nil {
		t.Fatalf("load initial config: %v", err)
	}
	cfg.TLS.LetsEncrypt.DNSCredentials = map[string]string{
		DNSUpdateTSIGFileKey:       "/etc/certbot/dns.conf",
		"DNSUPDATE_TSIG_KEY":       "acme.example.",
		"DNSUPDATE_TSIG_SECRET":    base64.StdEncoding.EncodeToString([]byte("private-tsig-secret")),
		"DNSUPDATE_TSIG_ALGORITHM": "hmac-sha256.",
	}
	if err := cfg.Save(dir); err != nil {
		t.Fatalf("save DNS credentials: %v", err)
	}
	secrets, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secrets), "private-tsig-secret") || !strings.Contains(string(secrets), "enc:v1:") {
		t.Fatalf("DNS credentials were not encrypted in secrets.yml (key_present=%t encrypted=%t encryption_key_present=%t)", strings.Contains(string(secrets), "DNSUPDATE_TSIG_SECRET"), strings.Contains(string(secrets), "enc:v1:"), cfg.Security.EncryptionKey != "")
	}
	reloaded, err := LoadServerConfig(dir)
	if err != nil {
		t.Fatalf("reload DNS credentials: %v", err)
	}
	if reloaded.TLS.LetsEncrypt.DNSCredentials["DNSUPDATE_TSIG_SECRET"] != cfg.TLS.LetsEncrypt.DNSCredentials["DNSUPDATE_TSIG_SECRET"] {
		t.Fatal("encrypted DNS credential did not decrypt on reload")
	}
	serverYAML, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverYAML), "/etc/certbot/dns.conf") {
		t.Fatal("DNS key file path was not retained in server.yml")
	}
}

func TestDNSCredentialImportRefreshesFileValuesAndPreservesNameserver(t *testing.T) {
	cfg := Default()
	cfg.TLS.LetsEncrypt.DNSCredentials = map[string]string{
		"DNSUPDATE_NAMESERVER": "configured.example.net:8053",
		"DNSUPDATE_TSIG_KEY":   "configured.example.",
	}
	keys := ApplyDNSCredentialImport(cfg, map[string]string{
		"DNSUPDATE_NAMESERVER":  "file.example.net:53",
		"DNSUPDATE_TSIG_KEY":    "file.example.",
		"DNSUPDATE_TSIG_SECRET": "file-secret",
	})
	if cfg.TLS.LetsEncrypt.DNSCredentials["DNSUPDATE_TSIG_KEY"] != "file.example." {
		t.Fatal("file import did not replace the TSIG key")
	}
	if cfg.TLS.LetsEncrypt.DNSCredentials["DNSUPDATE_NAMESERVER"] != "configured.example.net:8053" {
		t.Fatal("file import replaced an explicit nameserver")
	}
	if cfg.TLS.LetsEncrypt.DNSCredentials["DNSUPDATE_TSIG_SECRET"] != "file-secret" || len(keys) != 2 {
		t.Fatalf("file import did not refresh file-sourced credentials: %#v, %#v", cfg.TLS.LetsEncrypt.DNSCredentials, keys)
	}
}

func TestReadDNSCredentialKeyFileRejectsSymlinkAndRelativeEscape(t *testing.T) {
	dir := t.TempDir()
	sslDir := filepath.Join(dir, "ssl")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target.key")
	if err := os.WriteFile(target, []byte("key \"acme.\" { algorithm hmac-sha256.; secret \"dGVzdA==\"; };"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(sslDir, "link.key")); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if _, _, err := ReadDNSCredentialKeyFile(dir, "link.key"); err == nil {
		t.Fatal("symlinked DNS key file was accepted")
	}
	if _, _, err := ReadDNSCredentialKeyFile(dir, "../target.key"); err == nil {
		t.Fatal("relative DNS key path escaped config_dir/ssl")
	}
}
