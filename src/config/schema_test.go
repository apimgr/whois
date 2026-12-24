package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestConfigFileCanonicalTopLevelGroupsRoundTrip(t *testing.T) {
	input := `server:
  port: 64123
db:
  driver: postgres
log:
  access:
    type: nginx
    file: access.log
limit:
  read:
    requests: 88
  max_body_size: 12MB
update:
  branch: devel
reverse_whois:
  provider: viewdns
  api_key: operator-key
  max_results: 25
scheduler:
  timezone: UTC
  geoip_update:
    enabled: true
    schedule: '@weekly'
    timeout: 1h
web:
  csrf:
    enabled: false
`
	var configFile ConfigFile
	if err := yaml.Unmarshal([]byte(input), &configFile); err != nil {
		t.Fatalf("decode canonical config: %v", err)
	}
	if configFile.Server.Database.Driver != "postgres" {
		t.Errorf("database driver = %q, want postgres", configFile.Server.Database.Driver)
	}
	if configFile.Server.Logs.Access.Format != "nginx" || configFile.Server.Logs.Access.Filename != "access.log" {
		t.Errorf("access log config = %+v", configFile.Server.Logs.Access)
	}
	if configFile.Server.RateLimit.Read.Requests != 88 || configFile.Server.Limits.MaxBodySize != "12MB" {
		t.Errorf("limit config = rate %+v, limits %+v", configFile.Server.RateLimit, configFile.Server.Limits)
	}
	if configFile.Update.Branch != "devel" || configFile.Server.CSRF.Enabled {
		t.Errorf("top-level settings were not loaded: update=%+v csrf=%+v", configFile.Update, configFile.Server.CSRF)
	}
	if configFile.Server.ReverseWHOIS.Provider != "viewdns" || configFile.Server.ReverseWHOIS.APIKey != "operator-key" || configFile.Server.ReverseWHOIS.MaxResults != 25 {
		t.Errorf("project-specific reverse WHOIS settings were not loaded: %+v", configFile.Server.ReverseWHOIS)
	}
	if configFile.Server.Scheduler.Timezone != "UTC" || configFile.Server.Scheduler.Tasks["geoip_update"].Schedule != "@weekly" {
		t.Errorf("canonical scheduler settings were not loaded: %+v", configFile.Server.Scheduler)
	}

	encoded, err := yaml.Marshal(configFile)
	if err != nil {
		t.Fatalf("encode canonical config: %v", err)
	}
	text := string(encoded)
	for _, expected := range []string{"\ndb:\n", "\nlog:\n", "\nlimit:\n", "\nupdate:\n", "\nscheduler:\n", "geoip_update:", "\nweb:\n", "type: nginx", "file: access.log"} {
		if !strings.Contains(text, expected) {
			t.Errorf("canonical output missing %q:\n%s", expected, text)
		}
	}
	if strings.Contains(text, "\n  database:\n") || strings.Contains(text, "\n  logs:\n") || strings.Contains(text, "\n  rate_limit:\n") {
		t.Errorf("legacy nested groups were written:\n%s", text)
	}
}

func TestServerConfigSaveWritesCanonicalGroups(t *testing.T) {
	config := Default()
	config.Data.CVE.Source = "https://example.test/cves"
	config.ThirdParty.Maps.Provider = "openstreetmap"
	dir := t.TempDir()
	if err := config.Save(dir); err != nil {
		t.Fatalf("save config: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	for _, expected := range []string{"source: https://example.test/cves", "provider: openstreetmap"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("saved config missing %q:\n%s", expected, data)
		}
	}
}

func TestConfigFilePreservesCanonicalGroupsWithoutRuntimeFields(t *testing.T) {
	input := `data:
  dir: /var/lib/caswhois
  cve:
    source: https://example.test/cves
    api_key: secret-value
import:
  max_size: 32MB
third_party:
  maps:
    provider: openstreetmap
    enabled: true
url_detection:
  learning: false
  min_samples: 8
  sample_window: 30m
debug:
  pprof: false
  max_body_log_size: 4KB
`
	var configFile ConfigFile
	if err := yaml.Unmarshal([]byte(input), &configFile); err != nil {
		t.Fatalf("decode canonical config: %v", err)
	}
	if configFile.Server.Data.CVE.Source != "https://example.test/cves" || configFile.Server.Data.CVE.APIKey != "secret-value" {
		t.Errorf("CVE config was not modeled: %+v", configFile.Server.Data.CVE)
	}
	if configFile.Server.URLDetection.Learning || configFile.Server.URLDetection.MinSamples != 8 || configFile.Server.URLDetection.SampleWindow != "30m" {
		t.Errorf("URL detection config was not modeled: %+v", configFile.Server.URLDetection)
	}
	if configFile.Server.DebugConfig.Pprof || configFile.Server.DebugConfig.MaxBodyLogSize != "4KB" {
		t.Errorf("debug config was not modeled: %+v", configFile.Server.DebugConfig)
	}
	if !configFile.Server.ThirdParty.Maps.Enabled || configFile.Server.ThirdParty.Maps.Provider != "openstreetmap" {
		t.Errorf("third-party map config was not modeled: %+v", configFile.Server.ThirdParty.Maps)
	}
	encoded, err := yaml.Marshal(configFile)
	if err != nil {
		t.Fatalf("encode canonical config: %v", err)
	}
	for _, expected := range []string{"/var/lib/caswhois", "source: https://example.test/cves", "api_key: secret-value", "max_size: 32MB", "provider: openstreetmap", "enabled: true", "learning: false", "min_samples: 8", "sample_window: 30m", "pprof: false", "max_body_log_size: 4KB"} {
		if !strings.Contains(string(encoded), expected) {
			t.Errorf("round trip missing %q:\n%s", expected, encoded)
		}
	}
}

func TestDefaultExtraConfigGroupsHaveTypedValues(t *testing.T) {
	config := Default()
	if config.Data.CVE.Source != "https://services.nvd.nist.gov/rest/json/cves/2.0" || config.Data.Trivy.Enabled || config.Data.Trivy.Source != "ghcr.io/aquasecurity/trivy-db:2" {
		t.Fatalf("data defaults = %+v", config.Data)
	}
	if !config.URLDetection.Learning || config.URLDetection.MinSamples != 3 || config.URLDetection.SampleWindow != "5m" || !config.URLDetection.LogChanges || !config.URLDetection.LiveReload {
		t.Fatalf("URL detection defaults = %+v", config.URLDetection)
	}
	if !config.DebugConfig.Pprof || !config.DebugConfig.LogQueries || !config.DebugConfig.LogCache || config.DebugConfig.LogBodies || config.DebugConfig.MaxBodyLogSize != "10KB" || config.DebugConfig.BlockProfileRate != 1 || config.DebugConfig.MutexProfileFraction != 1 || !config.DebugConfig.RuntimeEndpoints {
		t.Fatalf("debug defaults = %+v", config.DebugConfig)
	}
	if config.ThirdParty.Maps.Enabled || config.ThirdParty.Maps.Provider != "openstreetmap" || config.ThirdParty.Maps.Proxy {
		t.Fatalf("map defaults = %+v", config.ThirdParty.Maps)
	}
	if task := config.Scheduler.Tasks["cve_update"]; task.RetryDelay != "5m" {
		t.Fatalf("cve_update retry delay = %q, want 5m", task.RetryDelay)
	}
}

func TestConfigFileLoadsPreviousNestedGroupsAndWritesCanonicalGroups(t *testing.T) {
	input := `server:
  port: 64124
  database:
    driver: sqlite
  logs:
    access:
      format: apache
      filename: access.log
  rate_limit:
    write:
      requests: 7
  notifications:
    webui:
      duration: 4
  pages:
    help:
      content: operator help
  tokens:
    max_linked: 9
  trusted_proxies:
    additional:
      - 192.0.2.1
update:
  branch: daily
`
	var configFile ConfigFile
	if err := yaml.Unmarshal([]byte(input), &configFile); err != nil {
		t.Fatalf("decode previous config: %v", err)
	}
	if configFile.Server.Database.Driver != "sqlite" || configFile.Server.RateLimit.Write.Requests != 7 {
		t.Fatalf("previous database/rate settings were not loaded: %+v", configFile.Server)
	}
	if configFile.Server.Notifications.WebUI.Duration != 4 || configFile.Server.Pages.Help.Content != "operator help" {
		t.Fatalf("previous notification/page settings were not loaded: %+v", configFile.Server)
	}
	if configFile.Server.Tokens.MaxLinked != 9 || len(configFile.Server.TrustedProxies.Additional) != 1 {
		t.Fatalf("previous token/proxy settings were not loaded: %+v", configFile.Server)
	}
	encoded, err := yaml.Marshal(configFile)
	if err != nil {
		t.Fatalf("encode migrated config: %v", err)
	}
	text := string(encoded)
	for _, expected := range []string{"\ndb:\n", "\nlog:\n", "\nlimit:\n", "\nnotify:\n", "\npage:\n", "\ntoken:\n", "\nproxy:\n"} {
		if !strings.Contains(text, expected) {
			t.Errorf("migrated output missing %q:\n%s", expected, text)
		}
	}
	if strings.Contains(text, "\n  database:\n") || strings.Contains(text, "\n  logs:\n") || strings.Contains(text, "\n  notifications:\n") {
		t.Errorf("migrated output retained old groups:\n%s", text)
	}
}
