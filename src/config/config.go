package config

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/whois/src/common/constants"
	"github.com/apimgr/whois/src/common/i18n"
	"github.com/apimgr/whois/src/svcmgr"
	"gopkg.in/yaml.v3"
)

const DefaultAPIVersion = "v1"

var secretsFileErrors sync.Map
var invalidServerTokenLogged sync.Once
var databaseConfigWarnings sync.Map
var cfgMigrationFailed sync.Map

// LogFileConfig is the runtime representation of one canonical log.* entry.
type LogFileConfig struct {
	// Enabled controls whether this log file is written (false = discard).
	Enabled  bool   `yaml:"enabled"`
	Filename string `yaml:"filename"`
	// Format selects the output format (apache/nginx/json for access; text/json for server/error).
	Format string `yaml:"format"`
	Custom string `yaml:"custom"`
	// Rotate is the rotation policy: daily, weekly, monthly, yearly, NMB, NGB, or combined.
	Rotate string `yaml:"rotate"`
	// Keep is the retention policy: none, N, Nd, Nw, Nm, forever.
	Keep string `yaml:"keep"`
	// Compress rotated files (only useful when keep > 0).
	Compress bool `yaml:"compress"`
}

// LogsConfig holds runtime settings mapped from the canonical log group.
type LogsConfig struct {
	// Level is the global log level: debug, info, warn, error.
	Level    string           `yaml:"level"`
	Access   LogFileConfig    `yaml:"access"`
	Server   LogFileConfig    `yaml:"server"`
	Error    LogFileConfig    `yaml:"error"`
	App      LogFileConfig    `yaml:"app"`
	Auth     LogFileConfig    `yaml:"auth"`
	Audit    LogFileConfig    `yaml:"audit"`
	Security LogFileConfig    `yaml:"security"`
	Debug    LogFileConfig    `yaml:"debug"`
	Remote   RemoteLogsConfig `yaml:"remote"`
}

type RemoteLogsConfig struct {
	IncludeDebug bool               `yaml:"include_debug"`
	Loki         RemoteLokiConfig   `yaml:"loki"`
	Syslog       RemoteSyslogConfig `yaml:"syslog"`
}

type RemoteLokiConfig struct {
	Enabled       bool                 `yaml:"enabled"`
	ForwardDebug  bool                 `yaml:"forward_debug"`
	PushURL       string               `yaml:"push_url"`
	TenantID      string               `yaml:"tenant_id"`
	Auth          RemoteLokiAuthConfig `yaml:"auth"`
	Labels        map[string]string    `yaml:"labels"`
	BatchSize     int                  `yaml:"batch_size"`
	FlushInterval string               `yaml:"flush_interval"`
	QueueCapacity int                  `yaml:"queue_capacity"`
}

type RemoteLokiAuthConfig struct {
	Type        string `yaml:"type"`
	BearerToken string `yaml:"bearer_token"`
	Username    string `yaml:"username"`
	Password    string `yaml:"password"`
}

type RemoteSyslogConfig struct {
	Enabled       bool                  `yaml:"enabled"`
	ForwardDebug  bool                  `yaml:"forward_debug"`
	Address       string                `yaml:"address"`
	Transport     string                `yaml:"transport"`
	AppName       string                `yaml:"app_name"`
	Facility      string                `yaml:"facility"`
	TLS           RemoteSyslogTLSConfig `yaml:"tls"`
	QueueCapacity int                   `yaml:"queue_capacity"`
}

type RemoteSyslogTLSConfig struct {
	VerifyPeer     bool   `yaml:"verify_peer"`
	CAFile         string `yaml:"ca_file"`
	ClientCertFile string `yaml:"client_cert_file"`
	ClientKeyFile  string `yaml:"client_key_file"`
}

// DefaultLogsConfig returns the spec-default logging configuration.
func DefaultLogsConfig() LogsConfig {
	return LogsConfig{
		Level: "info",
		Remote: RemoteLogsConfig{
			Loki:   RemoteLokiConfig{Auth: RemoteLokiAuthConfig{Type: "none"}, Labels: map[string]string{"service": constants.InternalName}, BatchSize: 1000, FlushInterval: "1s", QueueCapacity: 10000},
			Syslog: RemoteSyslogConfig{Transport: "udp", AppName: constants.InternalName, Facility: "user", TLS: RemoteSyslogTLSConfig{VerifyPeer: true}, QueueCapacity: 10000},
		},
		Access: LogFileConfig{
			Enabled:  true,
			Filename: "access.log",
			Format:   "apache",
			Rotate:   "monthly",
			Keep:     "none",
		},
		Server: LogFileConfig{
			Enabled:  true,
			Filename: "server.log",
			Format:   "text",
			Rotate:   "weekly,50MB",
			Keep:     "none",
		},
		Error: LogFileConfig{
			Enabled:  true,
			Filename: "error.log",
			Format:   "text",
			Rotate:   "weekly,50MB",
			Keep:     "none",
		},
		App: LogFileConfig{
			Enabled:  true,
			Filename: "app.log",
			Format:   "logfmt",
			Rotate:   "weekly,50MB",
			Keep:     "none",
		},
		Auth: LogFileConfig{
			Enabled:  true,
			Filename: "auth.log",
			Format:   "syslog",
			Rotate:   "weekly,50MB",
			Keep:     "none",
		},
		Audit: LogFileConfig{
			Enabled:  true,
			Filename: "audit.log",
			Format:   "json",
			Rotate:   "daily",
			Keep:     "none",
			Compress: false,
		},
		Security: LogFileConfig{
			Enabled:  true,
			Filename: "security.log",
			Format:   "fail2ban",
			Rotate:   "weekly,50MB",
			Keep:     "none",
		},
		Debug: LogFileConfig{
			Enabled:  false,
			Filename: "debug.log",
			Format:   "text",
			Rotate:   "weekly,50MB",
			Keep:     "none",
		},
	}
}

// RateLimitEndpointConfig holds per-endpoint-class rate-limit settings (AI.md PART 12).
type RateLimitEndpointConfig struct {
	// Requests is the max number of requests allowed per window.
	Requests int `yaml:"requests"`
	// Window is the sliding window length in seconds.
	Window int `yaml:"window"`
}

// RateLimitConfig holds rate-limiting settings for each endpoint class (AI.md PART 12).
type RateLimitConfig struct {
	// Read covers GET/HEAD endpoints.
	Read RateLimitEndpointConfig `yaml:"read"`
	// Write covers POST/PUT/PATCH/DELETE endpoints.
	Write RateLimitEndpointConfig `yaml:"write"`
	// Health covers /healthz, /readyz, /livez.
	Health RateLimitEndpointConfig `yaml:"health"`
	// Strict limits sensitive actions such as token reveal, rotation, restore and revoke.
	Strict RateLimitEndpointConfig `yaml:"strict"`
	// AuthFailures limits invalid or expired credential attempts per IP.
	AuthFailures RateLimitEndpointConfig `yaml:"auth_failures"`
	// GlobalBurst is the absolute per-IP ceiling across all endpoint types per minute.
	GlobalBurst int `yaml:"global_burst"`
}

// TokensConfig controls anonymous owner token lifecycle (AI.md PART 12).
type TokensConfig struct {
	MaxLinked     int    `yaml:"max_linked"`
	CookieMaxAge  string `yaml:"cookie_max_age"`
	IdlePurgeDays int    `yaml:"idle_purge_days"`
}

// ContactWebhooksConfig holds webhook delivery URLs for a contact role (AI.md PART 12).
type ContactWebhooksConfig struct {
	Telegram         string `yaml:"telegram"`
	TelegramSecret   string `yaml:"telegram_secret"`
	Discord          string `yaml:"discord"`
	DiscordSecret    string `yaml:"discord_secret"`
	Slack            string `yaml:"slack"`
	SlackSecret      string `yaml:"slack_secret"`
	Mattermost       string `yaml:"mattermost"`
	MattermostSecret string `yaml:"mattermost_secret"`
	Pushover         string `yaml:"pushover"`
	PushoverSecret   string `yaml:"pushover_secret"`
	Gotify           string `yaml:"gotify"`
	GotifySecret     string `yaml:"gotify_secret"`
	Generic          string `yaml:"generic"`
	GenericSecret    string `yaml:"generic_secret"`
}

// ContactRoleConfig holds the email address and webhooks for a single contact role.
type ContactRoleConfig struct {
	Email    string                `yaml:"email"`
	Webhooks ContactWebhooksConfig `yaml:"webhooks"`
}

// TrackingConfig holds analytics tracking settings (AI.md PART 12 — tracking.*).
type TrackingConfig struct {
	// Type selects the analytics provider: "umami", "simple", "cloudflare", or "" (none).
	Type string `yaml:"type"`
	// ID is the site token or beacon ID (provider-specific).
	ID string `yaml:"id"`
	// URL is the custom endpoint for self-hosted analytics (e.g., Umami).
	URL string `yaml:"url"`
}

// ContactConfig mirrors the server.contact block in server.yml (AI.md PART 12).
// Four roles: admin (server-internal alerts), security (vuln reports), abuse (abuse reports), general (contact form).
type ContactConfig struct {
	Admin    ContactRoleConfig `yaml:"admin"`
	Security ContactRoleConfig `yaml:"security"`
	Abuse    ContactRoleConfig `yaml:"abuse"`
	DPO      DPOContactConfig  `yaml:"dpo"`
	General  ContactRoleConfig `yaml:"general"`
}

// DPOContactConfig contains the public data protection officer contact.
type DPOContactConfig struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

// LimitsConfig holds request size and timeout settings (AI.md PART 12).
type LimitsConfig struct {
	// MaxBodySize is the maximum allowed request body (e.g. "10MB").
	MaxBodySize string `yaml:"max_body_size"`
	// ReadTimeout is the HTTP read timeout (e.g. "30s").
	ReadTimeout string `yaml:"read_timeout"`
	// WriteTimeout is the HTTP write timeout (e.g. "30s").
	WriteTimeout string `yaml:"write_timeout"`
	// IdleTimeout is the HTTP idle connection timeout (e.g. "120s").
	IdleTimeout string `yaml:"idle_timeout"`
}

// WebConfig holds top-level web-layer settings (AI.md PART 16).
// In server.yml this lives under the top-level web: key (sibling to server:).
type WebConfig struct {
	CORS    string           `yaml:"cors"`
	UI      UIConfig         `yaml:"ui"`
	Headers WebHeadersConfig `yaml:"headers"`
	Robots  WebRobotsConfig  `yaml:"robots"`
	// Security holds public coordinated-disclosure settings (AI.md PART 11).
	Security WebSecurityConfig `yaml:"security"`
	// Footer holds footer customization settings (AI.md PART 16 — web.footer.*).
	Footer FooterConfig `yaml:"footer"`
	// Announcements holds site-wide announcement banner settings (AI.md PART 16 — web.announcements.*).
	Announcements AnnouncementConfig `yaml:"announcements"`
}

type WebRobotsConfig struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

type WebHeadersConfig struct {
	NEL NELConfig `yaml:"nel"`
}

type NELConfig struct {
	Enabled           bool    `yaml:"enabled"`
	MaxAgeSeconds     int     `yaml:"max_age_seconds"`
	IncludeSubdomains bool    `yaml:"include_subdomains"`
	SampleRate        float64 `yaml:"sample_rate"`
}

type UIConfig struct {
	Theme  string `yaml:"theme"`
	Accent string `yaml:"accent"`
}

// WebSecurityConfig controls the public vulnerability reporting channels.
type WebSecurityConfig struct {
	ReportURL string `yaml:"report_url"`
	Expires   string `yaml:"expires"`
	Policy    string `yaml:"policy"`
}

// CORSConfig stores the parsed runtime web.cors policy.
type CORSConfig struct {
	AllowedOrigins []string `yaml:"-"`
}

// FooterConfig holds footer customization settings (AI.md PART 16 — web.footer.*).
type FooterConfig struct {
	// CustomHTML is sanitized branding HTML shown above the application footer.
	// "" = default branding; " " = disable branding row; otherwise sanitized custom HTML.
	CustomHTML string `yaml:"custom_html"`
}

// AnnouncementConfig holds site-wide announcement banner settings (AI.md PART 16 — web.announcements.*).
type AnnouncementConfig struct {
	Enabled  bool                  `yaml:"enabled"`
	Messages []AnnouncementMessage `yaml:"messages"`
}

// AnnouncementMessage describes a single announcement banner entry
// (AI.md PART 16 — Announcements → Announcement Structure).
type AnnouncementMessage struct {
	ID string `yaml:"id"`
	// Type is one of: warning, info, error, success.
	Type    string `yaml:"type"`
	Title   string `yaml:"title"`
	Message string `yaml:"message"`
	// Start and End are ISO 8601 timestamps; empty means unbounded.
	Start string `yaml:"start"`
	End   string `yaml:"end"`
	// Dismissible allows the user to hide the banner (persisted client-side).
	Dismissible bool `yaml:"dismissible"`
}

// ConfigFile bridges canonical top-level YAML groups to runtime settings.
// Server contains process identity; Extra preserves groups without runtime fields.
type ConfigFile struct {
	Server ServerConfig   `yaml:"server"`
	Web    WebConfig      `yaml:"web"`
	CLI    CLIConfig      `yaml:"cli"`
	Update UpdateConfig   `yaml:"update"`
	Output *OutputConfig  `yaml:"output,omitempty"`
	Extra  map[string]any `yaml:"-"`
}

// DataConfig controls downloaded vulnerability datasets (AI.md PART 5).
type DataConfig struct {
	CVE   CVEConfig   `yaml:"cve"`
	Trivy TrivyConfig `yaml:"trivy"`
}

// CVEConfig configures the NVD vulnerability feed.
type CVEConfig struct {
	Source string `yaml:"source"`
	APIKey string `yaml:"api_key"`
}

// TrivyConfig configures the optional Trivy database.
type TrivyConfig struct {
	Enabled bool   `yaml:"enabled"`
	Source  string `yaml:"source"`
}

// URLDetectionConfig controls trusted-proxy URL learning.
type URLDetectionConfig struct {
	Learning     bool   `yaml:"learning"`
	MinSamples   int    `yaml:"min_samples"`
	SampleWindow string `yaml:"sample_window"`
	LogChanges   bool   `yaml:"log_changes"`
	LiveReload   bool   `yaml:"live_reload"`
}

// DebugConfig controls diagnostics that are available only in debug mode.
type DebugConfig struct {
	Pprof                bool   `yaml:"pprof"`
	LogQueries           bool   `yaml:"log_queries"`
	LogCache             bool   `yaml:"log_cache"`
	LogBodies            bool   `yaml:"log_bodies"`
	MaxBodyLogSize       string `yaml:"max_body_log_size"`
	BlockProfileRate     int    `yaml:"block_profile_rate"`
	MutexProfileFraction int    `yaml:"mutex_profile_fraction"`
	RuntimeEndpoints     bool   `yaml:"runtime_endpoints"`
}

// ThirdPartyMapsConfig configures map tile and geocoder integration.
type ThirdPartyMapsConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Provider    string `yaml:"provider"`
	TileURL     string `yaml:"tile_url"`
	Attribution string `yaml:"attribution"`
	Proxy       bool   `yaml:"proxy"`
	GeocoderURL string `yaml:"geocoder_url"`
}

// ThirdPartySettingsConfig holds server-level third-party integrations.
type ThirdPartySettingsConfig struct {
	Maps ThirdPartyMapsConfig `yaml:"maps"`
}

type CLIConfig struct {
	BinaryDownload CLIBinaryDownloadConfig `yaml:"binary_download"`
}

type CLIBinaryDownloadConfig struct {
	Dir         string `yaml:"dir"`
	RequireAuth bool   `yaml:"require_auth"`
}

// CompressionConfig holds response compression settings (AI.md PART 12).
type CompressionConfig struct {
	Enabled bool `yaml:"enabled"`
	// Level is 1–9 (1=fastest, 9=best compression).
	Level int      `yaml:"level"`
	Types []string `yaml:"types"`
}

// TrustedProxiesConfig holds trusted reverse-proxy settings (AI.md PART 12).
type TrustedProxiesConfig struct {
	// Additional is a list of IP addresses, CIDRs, or DNS names to trust for X-Forwarded headers.
	Additional []string `yaml:"additional"`
}

// I18nConfig holds internationalization settings (AI.md PART 12).
type I18nConfig struct {
	DefaultLanguage string   `yaml:"default_language"`
	Supported       []string `yaml:"available_languages"`
}

var requiredI18nLanguages = []string{"en", "es", "fr", "ar", "de", "it"}

func normalizeI18nConfig(cfg *I18nConfig) error {
	if len(cfg.Supported) == 1 && cfg.Supported[0] == "en" {
		cfg.Supported = i18n.SupportedLanguages()
	}
	seen := make(map[string]bool, len(cfg.Supported))
	for _, code := range cfg.Supported {
		if !i18n.IsSupported(code) {
			return fmt.Errorf("unsupported language %q", code)
		}
		if seen[code] {
			return fmt.Errorf("language %q is listed more than once", code)
		}
		seen[code] = true
	}
	for _, code := range requiredI18nLanguages {
		if !seen[code] {
			return fmt.Errorf("supported languages must include required language %q", code)
		}
	}
	if !i18n.IsSupported(cfg.DefaultLanguage) || !seen[cfg.DefaultLanguage] {
		return fmt.Errorf("default language %q must be a registered enabled language", cfg.DefaultLanguage)
	}
	return nil
}

// BackupEncryptionConfig holds backup encryption settings (AI.md PART 21).
type BackupEncryptionConfig struct {
	// Enabled is true when a backup password has been set.
	Enabled bool `yaml:"enabled"`
}

// BackupRetentionConfig holds backup retention policy (AI.md PART 21).
type BackupRetentionConfig struct {
	// MaxBackups is the number of daily full backups to keep (≥1).
	MaxBackups int `yaml:"max_backups"`
	// KeepWeekly is the number of Sunday backups to retain (0 = disabled).
	KeepWeekly int `yaml:"keep_weekly"`
	// KeepMonthly is the number of 1st-of-month backups to retain (0 = disabled).
	KeepMonthly int `yaml:"keep_monthly"`
	// KeepYearly is the number of January-1st backups to retain (0 = disabled).
	KeepYearly int `yaml:"keep_yearly"`
	// MaxTotalSize is a hard cap on total backup volume: percent of device ("10%")
	// or absolute size ("50G", "500M"). "0" or empty disables the cap.
	// Overrides count limits: oldest backups are deleted first until under cap.
	MaxTotalSize string `yaml:"max_total_size"`
}

// BackupConfig holds backup settings (AI.md PART 21 — backup.*).
type BackupConfig struct {
	// Dir is the backup directory (defaults to {data_dir}/backups per PART 4).
	Dir        string                 `yaml:"dir"`
	Encryption BackupEncryptionConfig `yaml:"encryption"`
	Retention  BackupRetentionConfig  `yaml:"retention"`
}

// RestoreConfig contains operator restore extraction limits (AI.md PART 21).
type RestoreConfig struct {
	MaxArchiveSize  string `yaml:"max_archive_size"`
	MaxExpandedSize string `yaml:"max_expanded_size"`
	MaxFiles        int    `yaml:"max_files"`
	MaxPathLength   int    `yaml:"max_path_length"`
}

// ComplianceConfig holds compliance mode settings (AI.md PART 21).
type ComplianceConfig struct {
	// Enabled activates compliance mode (HIPAA, SOC2, etc.) — requires encrypted backups.
	Enabled bool `yaml:"enabled"`
}

// UpdateConfig holds self-update settings (AI.md PART 22 — update.*).
type UpdateConfig struct {
	// Branch selects the release channel: stable, beta, or devel.
	Branch string `yaml:"branch"`
	// AutoInstall runs the full update flow from the update_check scheduler
	// task when an eligible release is found. Default OFF: the task only
	// notifies; installing is always an explicit operator decision.
	AutoInstall bool `yaml:"auto_install"`
	// DeferDays is the defer window in days (0-365): a release is only
	// eligible for the update_check task once it is this many days old.
	// 0 = adopt releases immediately. Manual `--update check`/`--update yes`
	// always ignore this window.
	DeferDays     int    `yaml:"defer_days"`
	CLIMinVersion string `yaml:"cli_min_version"`
}

// MaintenanceSelfHealingConfig controls automatic recovery from critical
// errors (DB connection loss, disk write failures) — AI.md PART 5.
type MaintenanceSelfHealingConfig struct {
	// RetryInterval is the delay between recovery attempts (Go duration string).
	RetryInterval string `yaml:"retry_interval"`
	// MaxAttempts caps recovery attempts before giving up (0 = unlimited).
	MaxAttempts int `yaml:"max_attempts"`
}

// MaintenanceCleanupConfig controls automatic housekeeping thresholds used
// while the server is in maintenance mode (AI.md PART 5).
type MaintenanceCleanupConfig struct {
	// DiskThreshold is the disk usage percent that triggers cleanup.
	DiskThreshold int `yaml:"disk_threshold"`
	// LogRetentionDays is how many days of logs to keep during cleanup.
	LogRetentionDays int `yaml:"log_retention_days"`
	// BackupKeepCount is how many backups to keep during cleanup.
	BackupKeepCount int `yaml:"backup_keep_count"`
}

// MaintenanceNotifyConfig controls notifications sent when maintenance mode
// is entered or exited (AI.md PART 5).
type MaintenanceNotifyConfig struct {
	// OnEnter sends a notification when maintenance mode activates.
	OnEnter bool `yaml:"on_enter"`
	// OnExit sends a notification when maintenance mode deactivates.
	OnExit bool `yaml:"on_exit"`
}

// MaintenanceConfig holds maintenance-mode settings (AI.md PART 5 — maintenance.*).
type MaintenanceConfig struct {
	SelfHealing MaintenanceSelfHealingConfig `yaml:"self_healing"`
	Cleanup     MaintenanceCleanupConfig     `yaml:"cleanup"`
	Notify      MaintenanceNotifyConfig      `yaml:"notify"`
}

// TorConfig holds Tor hidden service settings (AI.md PART 31 — tor.*).
type TorConfig struct {
	Expose     bool   `yaml:"expose"`
	Binary     string `yaml:"binary"`
	UseNetwork bool   `yaml:"use_network"`
	// AllowUserPreference enables SOCKS proxy port so end-users can route their
	// own traffic through Tor even when server UseNetwork is false (AI.md PART 31).
	AllowUserPreference       bool   `yaml:"allow_user_preference"`
	MaxCircuits               int    `yaml:"max_circuits"`
	StartupTimeout            int    `yaml:"startup_timeout"`
	CircuitTimeout            int    `yaml:"circuit_timeout"`
	BootstrapTimeout          int    `yaml:"bootstrap_timeout"`
	SafeLogging               bool   `yaml:"safe_logging"`
	MaxStreamsPerCircuit      int    `yaml:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit bool   `yaml:"close_circuit_on_stream_limit"`
	BandwidthRate             string `yaml:"bandwidth_rate"`
	BandwidthBurst            string `yaml:"bandwidth_burst"`
	MaxMonthlyBandwidth       string `yaml:"max_monthly_bandwidth"`
	NumIntroPoints            int    `yaml:"num_intro_points"`
	VirtualPort               int    `yaml:"virtual_port"`
	// ContactEmail is the contact address shown exclusively in Tor responses (security.txt,
	// contact pages). When unset, no email appears in Tor responses — never falls back to
	// the clearnet contact email (AI.md PART 12 — Tor privacy rules).
	ContactEmail string `yaml:"contact_email"`
}

// I2PConfig controls the optional SAMv3 eepsite listener (AI.md PART 31.2).
type I2PConfig struct {
	Enabled          bool   `yaml:"enabled"`
	Expose           bool   `yaml:"expose"`
	Binary           string `yaml:"binary"`
	SAMAddress       string `yaml:"sam_address"`
	VirtualPort      int    `yaml:"virtual_port"`
	InboundLength    int    `yaml:"inbound_length"`
	OutboundLength   int    `yaml:"outbound_length"`
	InboundQuantity  int    `yaml:"inbound_quantity"`
	OutboundQuantity int    `yaml:"outbound_quantity"`
	SignatureType    int    `yaml:"signature_type"`
	BootstrapTimeout int    `yaml:"bootstrap_timeout"`
}

// PrivacyConfig holds privacy/consent settings for GDPR/CCPA compliance,
// including the cookie consent banner (AI.md PART 12 — privacy.*).
type PrivacyConfig struct {
	Data       DataPolicy       `yaml:"data"`
	Retention  RetentionPolicy  `yaml:"retention"`
	Consent    ConsentConfig    `yaml:"consent"`
	Cookies    CookieCategories `yaml:"cookies"`
	ThirdParty ThirdPartyConfig `yaml:"third_party"`
}

// DataPolicy controls data handling and CCPA compliance (AI.md PART 12).
type DataPolicy struct {
	// Sold defaults to false — we do NOT sell data (MIT users can enable).
	Sold bool `yaml:"sold"`
	// StoredOnServer is always true — all data stays on this server.
	StoredOnServer bool               `yaml:"stored_on_server"`
	Sharing        []SharingCondition `yaml:"sharing"`
}

// SharingCondition documents one scenario where data MAY be shared.
type SharingCondition struct {
	// Condition is one of: analytics, email, user_initiated.
	Condition string `yaml:"condition"`
	When      string `yaml:"when"`
	Data      string `yaml:"data"`
}

// RetentionPolicy documents how long user data is kept.
type RetentionPolicy struct {
	Period            string `yaml:"period"`
	ExportAvailable   bool   `yaml:"export_available"`
	DeletionAvailable bool   `yaml:"deletion_available"`
}

// ConsentConfig configures the cookie consent banner (AI.md PART 12).
type ConsentConfig struct {
	ShowUntilAcknowledged bool `yaml:"show_until_acknowledged"`
	DefaultEnabled        bool `yaml:"default_enabled"`
	// Message is used when Data.Sold is false.
	Message string `yaml:"message"`
	// MessageIfSold is used when Data.Sold is true.
	MessageIfSold string `yaml:"message_if_sold"`
	Policy        struct {
		Text string `yaml:"text"`
		URL  string `yaml:"url"`
	} `yaml:"policy"`
	Buttons struct {
		Decline string `yaml:"decline"`
		Accept  string `yaml:"accept"`
	} `yaml:"buttons"`
	// Position is "top" or "bottom".
	Position        string `yaml:"position"`
	ShowPreferences bool   `yaml:"show_preferences"`
	PreferencesText string `yaml:"preferences_text"`
}

// CookieCategories describes the cookie categories shown in the consent banner.
type CookieCategories struct {
	Essential   CookieCategory  `yaml:"essential"`
	Preferences CookieCategory  `yaml:"preferences"`
	Analytics   AnalyticsCookie `yaml:"analytics"`
}

// CookieCategory describes one cookie category.
type CookieCategory struct {
	Enabled     bool   `yaml:"enabled"`
	Description string `yaml:"description"`
}

// AnalyticsCookie extends CookieCategory with sold/not-sold description suffixes.
type AnalyticsCookie struct {
	CookieCategory           `yaml:",inline"`
	DescriptionSuffixNotSold string `yaml:"description_suffix_not_sold"`
	DescriptionSuffixSold    string `yaml:"description_suffix_sold"`
}

// ThirdPartyConfig lists third-party services that receive data.
type ThirdPartyConfig struct {
	Services []ThirdPartyService `yaml:"services"`
}

// ThirdPartyService describes one third-party data recipient.
type ThirdPartyService struct {
	Name      string `yaml:"name"`
	Purpose   string `yaml:"purpose"`
	DataSent  string `yaml:"data_sent"`
	PolicyURL string `yaml:"policy_url"`
}

// GetConsentMessage returns the banner message appropriate for the Sold setting.
func (p *PrivacyConfig) GetConsentMessage() string {
	if p.Data.Sold {
		return p.Consent.MessageIfSold
	}
	return p.Consent.Message
}

// GetAnalyticsDescription returns the analytics cookie description with the
// suffix appropriate for the Sold setting.
func (p *PrivacyConfig) GetAnalyticsDescription() string {
	base := p.Cookies.Analytics.Description
	if p.Data.Sold {
		return base + " " + p.Cookies.Analytics.DescriptionSuffixSold
	}
	return base + " " + p.Cookies.Analytics.DescriptionSuffixNotSold
}

// GetDataUsageContent returns the privacy page data-usage section
// appropriate for the Sold setting.
func (p *PrivacyConfig) GetDataUsageContent(language string) string {
	if p.Data.Sold {
		return i18n.Translate(language, "privacy.usage_content_if_sold")
	}
	return i18n.Translate(language, "privacy.usage_content")
}

// IsCCPAApplicable returns true if CCPA "Do Not Sell" disclosure is required.
func (p *PrivacyConfig) IsCCPAApplicable() bool {
	return p.Data.Sold
}

// TypeName returns the human-readable name of the configured analytics
// provider for display on the privacy page (AI.md PART 16 — /server/privacy).
func (t *TrackingConfig) TypeName() string {
	switch t.Type {
	case "umami":
		return "Umami"
	case "simple":
		return "Simple Analytics"
	case "cloudflare":
		return "Cloudflare Web Analytics"
	default:
		return ""
	}
}

// PagesConfig holds per-page content overrides for the standard /server/*
// content pages (AI.md PART 16 — Standard Pages → Configuration).
type PagesConfig struct {
	Contact ContactPageConfig `yaml:"contact"`
	Help    HelpPageConfig    `yaml:"help"`
}

// ContactPageConfig controls the /server/contact form.
type ContactPageConfig struct {
	Enabled bool `yaml:"enabled"`
	// Captcha selects the spam-prevention method: recaptcha, hcaptcha, simple.
	Captcha          string         `yaml:"captcha"`
	Antispam         AntispamConfig `yaml:"antispam"`
	CaptchaSiteKey   string         `yaml:"captcha_site_key"`
	CaptchaSecretKey string         `yaml:"captcha_secret_key"`
	// SuccessMessage is shown after a successful form submission.
	SuccessMessage string `yaml:"success_message"`
}

type AntispamConfig struct {
	Honeypot            bool     `yaml:"honeypot"`
	MinFillSeconds      int      `yaml:"min_fill_seconds"`
	MaxAgeSeconds       int      `yaml:"max_age_seconds"`
	PerIP               int      `yaml:"per_ip"`
	PerEmail            int      `yaml:"per_email"`
	Global              int      `yaml:"global"`
	Window              string   `yaml:"window"`
	MaxLinks            int      `yaml:"max_links"`
	RejectMarkup        bool     `yaml:"reject_markup"`
	BlockedWords        []string `yaml:"blocked_words"`
	BlockedEmailDomains []string `yaml:"blocked_email_domains"`
}

// HelpPageConfig holds project-specific Markdown content for the help page.
type HelpPageConfig struct {
	Content any    `yaml:"content"`
	MCP     string `yaml:"mcp"`
}

// DefaultMCPHelpContent documents the WHOIS tools available to MCP clients.
const DefaultMCPHelpContent = `## Example prompts

- "Look up google.com and summarize the registrar, creation and expiry dates, nameservers, and lookup source." Use **whoisLookup** for automatic query detection, or **domainLookup**, **ipLookup**, or **asnLookup** when the query type is known. RDAP is preferred, with WHOIS fallback; successful results are stored in the local dataset and may be served from cache.
- "Check whether 8.8.8.8 is a valid lookup query without contacting an upstream registry." Use **validateQuery** for syntax checks; it does not perform a lookup.
- "Search the local dataset for records registered to Google LLC." Use **ownerSearch** with the owner query parameter. It searches locally stored registrant name, organization, and email fields and does not make an upstream query.
- "Show the supported registry servers and current service statistics." Use **listWhoisServers** and **getStats** for public service information. Use **getHealth** for the public health check.

Operator-token tools include **bulkLookup** for batches of up to 100 queries, **listSchedulerTasks** for scheduler status, **runSchedulerTask** to trigger one task, **listBackups** for backup status, and **createBackup** to start a backup. These tools are hidden from owner tokens. MCP exposes tools only; this project does not publish MCP resources or prompts.`

// CacheConfig holds cache backend settings (AI.md PART 12 — cache.*).
// Cache is optional and defaults to in-process memory; Valkey/Redis is
// supported for persistence across restarts.
type CacheConfig struct {
	// Type is one of: none, memory (default), valkey, redis.
	Type string `yaml:"type"`
	// URL takes precedence over host/port/username/password/db when set.
	// Format: redis://user:password@host:port/db or valkey://...
	URL           string `yaml:"url"`
	Host          string `yaml:"host"`
	Port          int    `yaml:"port"`
	Username      string `yaml:"username"`
	Password      string `yaml:"password"`
	DB            int    `yaml:"db"`
	TLS           bool   `yaml:"tls"`
	TLSSkipVerify bool   `yaml:"tls_skip_verify"`
	TLSCA         string `yaml:"tls_ca"`
	TLSCert       string `yaml:"tls_cert"`
	TLSKey        string `yaml:"tls_key"`
	PoolSize      int    `yaml:"pool_size"`
	MinIdle       int    `yaml:"min_idle"`
	Timeout       string `yaml:"timeout"`
	Prefix        string `yaml:"prefix"`
	TTL           string `yaml:"ttl"`
}

// MetricsConfig holds Prometheus metrics settings (AI.md PART 20 — metrics.*).
type MetricsConfig struct {
	Enabled        bool              `yaml:"enabled"`
	Endpoint       string            `yaml:"endpoint"`
	IncludeSystem  bool              `yaml:"include_system"`
	IncludeRuntime bool              `yaml:"include_runtime"`
	Root           MetricsRootConfig `yaml:"root"`
	Auth           MetricsAuthConfig `yaml:"auth"`
	Loki           MetricsLokiConfig `yaml:"loki"`
	// DurationBuckets are the Prometheus histogram buckets (seconds) used for
	// request/task duration metrics. Empty = built-in PART 20 defaults.
	DurationBuckets []float64 `yaml:"duration_buckets"`
	// SizeBuckets are the Prometheus histogram buckets (bytes) used for
	// request/response size metrics. Empty = built-in PART 20 defaults.
	SizeBuckets []float64 `yaml:"size_buckets"`
}

type MetricsRootConfig struct {
	Enabled bool `yaml:"enabled"`
}

type MetricsAuthConfig struct {
	AllowUnauthenticated bool          `yaml:"allow_unauthenticated"`
	Tokens               MetricsTokens `yaml:"tokens"`
}

type MetricsTokens struct {
	Prometheus string `yaml:"prometheus"`
	Grafana    string `yaml:"grafana"`
	Loki       string `yaml:"loki"`
}

type MetricsLokiConfig struct {
	MaxEntries int    `yaml:"max_entries"`
	MaxAge     string `yaml:"max_age"`
}

// DatabaseConfig holds database connection settings mapped from canonical db.*.
type DatabaseConfig struct {
	// Driver selects SQLite or one of the supported remote database engines.
	Driver string `yaml:"driver"`
	// URL is the database connection string and is saved after first-run seeding.
	// A value here takes precedence over the separate connection fields.
	URL           string `yaml:"url"`
	Host          string `yaml:"host"`
	Port          string `yaml:"port"`
	Name          string `yaml:"name"`
	Username      string `yaml:"username"`
	Password      string `yaml:"password"`
	SSLMode       string `yaml:"sslmode"`
	SSLCA         string `yaml:"ssl_ca"`
	SSLCert       string `yaml:"ssl_cert"`
	SSLKey        string `yaml:"ssl_key"`
	InvalidReason string `yaml:"-"`
	// Token is the libSQL auth token passed separately to the connector.
	Token string `yaml:"token"`
	// Dir is the directory containing SQLite files.
	Dir string `yaml:"dir"`
}

// BrandingConfig holds branding settings from canonical branding.*.
type BrandingConfig struct {
	Title       string          `yaml:"title"`
	Tagline     string          `yaml:"tagline"`
	Description string          `yaml:"description"`
	Theme       string          `yaml:"theme"`
	AccentColor string          `yaml:"accent_color"`
	Logo        string          `yaml:"logo"`
	Favicon     string          `yaml:"favicon"`
	Content     BrandingContent `yaml:"content"`
}

// OutputConfig controls decorative terminal output.
type OutputConfig struct {
	Color *bool `yaml:"color,omitempty"`
	Emoji *bool `yaml:"emoji,omitempty"`
}

// BrandingContent contains safe operator-authored fragments for shared pages.
type BrandingContent struct {
	Header  string          `yaml:"header"`
	About   ContentOverride `yaml:"about"`
	Privacy ContentOverride `yaml:"privacy"`
	Terms   ContentOverride `yaml:"terms"`
	Footer  ContentOverride `yaml:"footer"`
}

type ContentOverride struct {
	Format string `yaml:"format"`
	Body   any    `yaml:"body"`
}

type SEOConfig struct {
	Keywords       []string          `yaml:"keywords"`
	Author         string            `yaml:"author"`
	OGImage        string            `yaml:"og_image"`
	TwitterHandle  string            `yaml:"twitter_handle"`
	TitleSeparator string            `yaml:"title_separator"`
	MetaTags       map[string]string `yaml:"meta_tags"`
	Canonical      string            `yaml:"canonical"`
	Noindex        bool              `yaml:"noindex"`
	Sitemap        SitemapConfig     `yaml:"sitemap"`
}

type SitemapConfig struct {
	MaxURLs       int  `yaml:"max_urls"`
	IncludeImages bool `yaml:"include_images"`
}

// GeoIPDatabasesConfig holds which MMDB databases to enable (AI.md PART 19).
type GeoIPDatabasesConfig struct {
	ASN     bool `yaml:"asn"`
	Country bool `yaml:"country"`
	City    bool `yaml:"city"`
	WHOIS   bool `yaml:"whois"`
}

// GeoIPConfig holds GeoIP settings (AI.md PART 19 — geoip.*).
type GeoIPConfig struct {
	Enabled bool `yaml:"enabled"`
	// Dir is the directory for downloaded MMDB files (defaults to {data_dir}/security/geoip).
	Dir string `yaml:"dir"`
	// DenyCountries lists ISO 3166-1 alpha-2 country codes to block.
	DenyCountries []string `yaml:"deny_countries"`
	// AllowCountries allows ONLY listed countries; takes precedence over DenyCountries when both set.
	AllowCountries []string             `yaml:"allow_countries"`
	Databases      GeoIPDatabasesConfig `yaml:"databases"`
}

// TLSConfig holds Let's Encrypt / TLS settings (AI.md PART 15).
type TLSConfig struct {
	// Enabled activates TLS. When true, the server requests a cert on startup if
	// none is found at the certificate lookup paths (PART 15).
	Enabled bool   `yaml:"enabled"`
	Cert    string `yaml:"cert"`
	Key     string `yaml:"key"`
	// Domain overrides the FQDN used for the certificate (defaults to server.fqdn).
	Domain string `yaml:"domain"`
	// Email is the ACME account contact email required for Let's Encrypt registration.
	Email string `yaml:"email"`
	// Challenge is the ACME challenge type: "http-01" (default), "tls-alpn-01", "dns-01".
	Challenge string `yaml:"challenge"`
	// MinVersion is the minimum TLS version: "1.2" (default) or "1.3".
	MinVersion string `yaml:"min_version"`
	// Staging selects the Let's Encrypt staging environment (for testing).
	Staging bool `yaml:"staging"`
	// DNSProvider is the lego DNS provider name used for DNS-01 challenges (e.g., "cloudflare").
	DNSProvider string `yaml:"dns_provider"`
	// LetsEncrypt holds ACME-specific credentials and settings.
	LetsEncrypt TLSLetsEncryptConfig `yaml:"letsencrypt"`
}

type TLSLetsEncryptConfig struct {
	// DNSCredentials holds provider-specific credential key-value pairs for DNS-01.
	DNSCredentials map[string]string `yaml:"dns_credentials"`
}

// CSRFConfig holds CSRF protection settings (AI.md PART 16 — CSRF Protection).
// Uses the stateless double-submit cookie pattern; no server-side session storage.
type CSRFConfig struct {
	// Enabled activates CSRF validation. Default true; set false only for
	// API-only deployments with no browser forms at all.
	Enabled bool `yaml:"enabled"`
	// TokenLength is the number of random bytes used to generate each token.
	TokenLength int `yaml:"token_length"`
	// CookieName is the name of the CSRF token cookie.
	CookieName string `yaml:"cookie_name"`
	// HeaderName is the header carrying the token on XHR/fetch requests.
	HeaderName string `yaml:"header_name"`
	// Secure controls the cookie's Secure attribute: "auto" (Secure when the
	// request is HTTPS), "true", or "false".
	Secure string `yaml:"secure"`
	// ExemptPaths lists glob patterns exempt from CSRF validation (e.g.,
	// webhook receivers, external callbacks).
	ExemptPaths []string `yaml:"exempt_paths"`
}

// SMTPConfig holds SMTP connection settings (AI.md PART 17).
type SMTPConfig struct {
	// Host is the SMTP server hostname. Empty = auto-detect on startup.
	Host string `yaml:"host"`
	// Port is the SMTP server port (default 587).
	Port int `yaml:"port"`
	// Username for SMTP auth (optional).
	Username string `yaml:"username"`
	// Password for SMTP auth (optional).
	Password string `yaml:"password"`
	// TLS is the TLS mode: auto, starttls, tls, none (default: auto).
	TLS string `yaml:"tls"`
}

// EmailFromConfig holds the sender identity for outgoing mail (AI.md PART 17).
type EmailFromConfig struct {
	// Name is the display name shown in From: header (defaults to app title).
	Name string `yaml:"name"`
	// Email is the From: address (defaults to no-reply@{fqdn}).
	Email string `yaml:"email"`
}

// EmailEventsConfig controls which lifecycle events trigger an email notification
// (AI.md PART 17 — notify.email.events.*).
type EmailEventsConfig struct {
	Startup          bool `yaml:"startup"`
	Shutdown         bool `yaml:"shutdown"`
	BackupComplete   bool `yaml:"backup_complete"`
	BackupFailed     bool `yaml:"backup_failed"`
	SSLExpiring      bool `yaml:"ssl_expiring"`
	SSLRenewed       bool `yaml:"ssl_renewed"`
	SSLRenewalFailed bool `yaml:"ssl_renewal_failed"`
	SecurityAlert    bool `yaml:"security_alert"`
	SchedulerError   bool `yaml:"scheduler_error"`
	UpdateAvailable  bool `yaml:"update_available"`
	UpdateInstalled  bool `yaml:"update_installed"`
	UpdateFailed     bool `yaml:"update_failed"`
	UpdateStaged     bool `yaml:"update_staged"`
}

// EmailNotificationsConfig holds email notification settings (AI.md PART 17).
type EmailNotificationsConfig struct {
	SMTP   SMTPConfig        `yaml:"smtp"`
	From   EmailFromConfig   `yaml:"from"`
	Events EmailEventsConfig `yaml:"events"`
}

// WebUINotificationsConfig holds in-browser toast/notification settings
// (AI.md PART 17 — notify.webui.*).
type WebUINotificationsConfig struct {
	// Position is the on-screen placement: top-right, top-left, bottom-right, bottom-left.
	Position string `yaml:"position"`
	// Duration is how long a notification stays visible, in seconds.
	Duration        int `yaml:"duration"`
	WarningDuration int `yaml:"warning_duration"`
}

// NotificationsConfig holds all notification channel settings (AI.md PART 17).
type NotificationsConfig struct {
	WebUI WebUINotificationsConfig `yaml:"webui"`
	Email EmailNotificationsConfig `yaml:"email"`
}

// TaskConfig holds per-task overrides for a built-in scheduler task
// (AI.md PART 18 — server.scheduler.tasks.<id>.*). Zero values mean
// "use the task's built-in default from src/scheduler/tasks.go".
type TaskConfig struct {
	// Schedule is a cron expression overriding the task's built-in schedule.
	Schedule string `yaml:"schedule"`
	Timeout  string `yaml:"timeout"`
	// Enabled overrides whether the task runs. Persisted enable/disable state
	// (via the "scheduler enable/disable" CLI or scheduler_tasks table) wins
	// after first run.
	Enabled bool `yaml:"enabled"`
	// RetryOnFail overrides whether a failed run is retried. nil = keep the
	// task's built-in retry policy.
	RetryOnFail *bool `yaml:"retry_on_fail"`
	// RetryDelay overrides the delay before the first retry (e.g. "5m").
	RetryDelay string `yaml:"retry_delay"`
	// Verify requests a post-run integrity check (used by backup_daily/backup_hourly).
	Verify bool `yaml:"verify"`
	// Retention overrides backup retention (used by backup_daily/backup_hourly).
	Retention *BackupRetentionConfig `yaml:"retention"`
	// RestartOnFail requests a service restart on repeated failure (used by tor_health).
	RestartOnFail bool `yaml:"restart_on_fail"`
}

// SchedulerConfig holds scheduler settings (AI.md PART 18).
type SchedulerConfig struct {
	// Timezone for scheduled tasks (IANA timezone name, e.g. "America/New_York")
	Timezone string `yaml:"timezone"`
	// CatchUpWindow is how far back the scheduler replays missed tasks on restart ("1h", "30m", etc.)
	CatchUpWindow string `yaml:"catch_up_window"`
	// MaxRetries is the default retry count applied when a task's TaskConfig
	// enables retry_on_fail without specifying its own count (default 3).
	MaxRetries int `yaml:"max_retries"`
	// RetryDelay is the default delay before the first retry (default "5m").
	RetryDelay string `yaml:"retry_delay"`
	// Backoff is the default retry backoff strategy: "linear" or "exponential"
	// (default "exponential" — e.g. 5m, 10m, 20m).
	Backoff string `yaml:"backoff"`
	// Tasks holds per-task overrides keyed by task ID (e.g. "backup_daily").
	Tasks map[string]TaskConfig `yaml:"tasks"`
}

// HealthzRootConfig controls the optional /healthz root alias (AI.md PART 13).
type HealthzRootConfig struct {
	// Enabled controls whether /healthz (root alias) is registered.
	// When false, only /server/healthz and /api/{version}/server/healthz are available.
	Enabled bool `yaml:"enabled"`
}

// HealthzConfig holds health endpoint settings (AI.md PART 13).
type HealthzConfig struct {
	// Root controls the optional /healthz root alias.
	Root HealthzRootConfig `yaml:"root"`
}

// SecurityConfig holds secret-backed security settings (AI.md PART 11).
type SecurityConfig struct {
	EncryptionKey        string                `yaml:"encryption_key,omitempty"`
	EncryptionKeyVersion int                   `yaml:"encryption_key_version,omitempty"`
	Reports              SecurityReportsConfig `yaml:"reports"`
	Blocklists           BlocklistsConfig      `yaml:"blocklists"`
}

type BlocklistsConfig struct {
	Enabled       bool                    `yaml:"enabled"`
	AutoUpdate    bool                    `yaml:"auto_update"`
	Action        string                  `yaml:"action"`
	RejectMessage string                  `yaml:"reject_message"`
	LogBlocked    bool                    `yaml:"log_blocked"`
	ExtraSources  []BlocklistSourceConfig `yaml:"extra_sources"`
}

type BlocklistSourceConfig struct {
	ID      string `yaml:"id"`
	Type    string `yaml:"type"`
	URL     string `yaml:"url"`
	Format  string `yaml:"format"`
	Enabled *bool  `yaml:"enabled"`
}

type SecurityReportsConfig struct {
	RetentionDays int `yaml:"retention_days"`
}

// ServerConfig holds all server configuration
// ReverseWHOISConfig holds settings for the owner-search / reverse WHOIS feature (AI.md PART 14).
// Local history is always searched first; an external provider is queried only when configured
// and no local results are found.
type ReverseWHOISConfig struct {
	// Provider selects the external reverse-WHOIS service: "securitytrails", "whoxy", "viewdns", or "" (none).
	Provider string `yaml:"provider"`
	// APIKey is the operator-default API key for the configured provider. Never logged.
	// Never persisted from per-request X-Provider-Key headers.
	APIKey string `yaml:"api_key"`
	// MaxResults caps the total number of results returned per search (default 100).
	MaxResults int `yaml:"max_results"`
}

type ServerConfig struct {
	// Server settings
	Port        int    `yaml:"port"`
	HTTPPort    int    `yaml:"-"`
	HTTPSPort   int    `yaml:"-"`
	Address     string `yaml:"address"`
	Mode        string `yaml:"mode"`
	FQDN        string `yaml:"fqdn"`
	Daemonize   bool   `yaml:"daemonize"`
	PIDFile     bool   `yaml:"pidfile"`
	PIDFilePath string `yaml:"-"`
	// APIVersion is the API version prefix (default "v1"). Used in route registration.
	APIVersion string `yaml:"api_version"`
	// User and Group are the unprivileged service account the server drops to
	// after binding a privileged port when started as root (AI.md PART 23).
	// Defaults to the frozen internal name "caswhois". Ignored on Windows
	// (which uses a Virtual Service Account) and when not running as root.
	User  string `yaml:"user"`
	Group string `yaml:"group"`
	// BaseURL is the URL path prefix for all routes (AI.md PART 12 — baseurl).
	BaseURL string `yaml:"baseurl"`

	// Path settings.
	ConfigDir             string                   `yaml:"config_dir"`
	DataDir               string                   `yaml:"data_dir"`
	LogDir                string                   `yaml:"log_dir"`
	CacheDir              string                   `yaml:"cache_dir"`
	GeneratedSecrets      []string                 `yaml:"-"`
	ConfigUpdatedKeys     []string                 `yaml:"-"`
	ConfigExtra           map[string]any           `yaml:"-"`
	LegacyAppSecrets      map[string]string        `yaml:"-"`
	ConfigMigrationFailed bool                     `yaml:"-"`
	ConfigConflict        bool                     `yaml:"-"`
	Data                  DataConfig               `yaml:"data"`
	URLDetection          URLDetectionConfig       `yaml:"url_detection"`
	DebugConfig           DebugConfig              `yaml:"debug"`
	ThirdParty            ThirdPartySettingsConfig `yaml:"third_party"`
	// Database settings (AI.md PART 10 — db.*)
	Database DatabaseConfig `yaml:"database"`
	// Security secrets are loaded from secrets.yml and never written to server.yml.
	Security SecurityConfig `yaml:"security"`

	// Branding settings (AI.md PART 16 — branding.*)
	Branding BrandingConfig `yaml:"branding"`
	Output   OutputConfig   `yaml:"-"`
	SEO      SEOConfig      `yaml:"seo"`

	// TLS / Let's Encrypt settings (AI.md PART 15 — ssl.*)
	TLS TLSConfig `yaml:"ssl"`

	// CSRF protection settings (AI.md PART 16 — server.csrf.*)
	CSRF CSRFConfig `yaml:"csrf"`

	// Cors is the parsed runtime form of web.cors.
	Cors CORSConfig `yaml:"-"`

	// Web is populated from the top-level web: key by ConfigFile;
	// stored here so handlers can access it via s.config.Web.
	Web WebConfig `yaml:"-"`
	CLI CLIConfig `yaml:"-"`

	// Request size and timeout limits (AI.md PART 12)
	Limits LimitsConfig `yaml:"limits"`

	// Response compression settings (AI.md PART 12)
	Compression CompressionConfig `yaml:"compression"`

	// Trusted reverse-proxy settings (AI.md PART 12)
	TrustedProxies TrustedProxiesConfig `yaml:"trusted_proxies"`

	// Internationalization settings (AI.md PART 12)
	I18n I18nConfig `yaml:"i18n"`

	// Rate limiting settings (AI.md PART 12 — nested per endpoint class)
	RateLimit RateLimitConfig `yaml:"rate_limit"`
	Tokens    TokensConfig    `yaml:"tokens"`

	// GeoIP settings (AI.md PART 19 — geoip.*)
	GeoIP GeoIPConfig `yaml:"geoip"`

	// Metrics settings (AI.md PART 20 — metrics.*)
	Metrics MetricsConfig `yaml:"metrics"`

	// Backup settings (AI.md PART 21 — backup.*)
	Backup BackupConfig `yaml:"backup"`
	// Restore limits protect operator initiated disaster recovery (AI.md PART 21).
	Restore RestoreConfig `yaml:"restore"`

	// Compliance settings (AI.md PART 21 — compliance.*)
	Compliance ComplianceConfig `yaml:"compliance"`

	// Update settings are stored in the top-level update section of server.yml.
	Update UpdateConfig `yaml:"-"`

	// Tor hidden service settings (AI.md PART 31 — tor.*)
	Tor TorConfig `yaml:"tor"`
	// I2P eepsite settings (AI.md PART 31.2).
	I2P I2PConfig `yaml:"i2p"`

	// Maintenance-mode settings — self-healing, cleanup, notify (AI.md PART 5 — maintenance.*)
	Maintenance MaintenanceConfig `yaml:"maintenance"`

	// Privacy/consent settings — GDPR/CCPA (AI.md PART 12 — privacy.*)
	Privacy PrivacyConfig `yaml:"privacy"`

	// Cache backend settings (AI.md PART 12 — cache.*)
	Cache CacheConfig `yaml:"cache"`

	// Notifications settings (AI.md PART 17 — notify.email.smtp.*)
	Notifications NotificationsConfig `yaml:"notifications"`

	// Contact configuration (AI.md PART 12)
	Contact ContactConfig `yaml:"contact"`

	// Analytics tracking configuration (AI.md PART 12 — tracking.*)
	Tracking TrackingConfig `yaml:"tracking"`

	// Logging configuration (AI.md PART 11)
	Logs LogsConfig `yaml:"logs"`

	// Scheduler configuration (AI.md PART 18)
	Scheduler SchedulerConfig `yaml:"scheduler"`

	// Healthz endpoint configuration (AI.md PART 13)
	Healthz HealthzConfig `yaml:"healthz"`

	// Reverse WHOIS settings — local history + optional external provider (AI.md PART 14)
	ReverseWHOIS ReverseWHOISConfig `yaml:"reverse_whois"`

	// Pages settings for the standard /server/* content pages (AI.md PART 16 — Standard Pages).
	Pages PagesConfig `yaml:"pages"`

	// Debug mode
	Debug bool `yaml:"-"`

	// ServerToken is the global operator token (AI.md PART 12).
	// Auto-generated on first run (adm_ + 32 base62 chars); stored in secrets.yml.
	// Validated by SHA-256-hashing the inbound bearer and using subtle.ConstantTimeCompare.
	// NEVER written to the DB. Config yaml key is "token" (server.token per spec).
	ServerToken          string `yaml:"token,omitempty"`
	ServerTokenInvalid   bool   `yaml:"-"`
	SecretsUnreadable    bool   `yaml:"-"`
	secretsFileMalformed bool   `yaml:"-"`
	// InstallationSecret is loaded from server.db for legacy maintenance callers.
	InstallationSecret string `yaml:"-"`
}

// Default returns a ServerConfig with sane defaults
func Default() *ServerConfig {
	return &ServerConfig{
		Data: DataConfig{
			CVE:   CVEConfig{Source: "https://services.nvd.nist.gov/rest/json/cves/2.0"},
			Trivy: TrivyConfig{Enabled: false, Source: "ghcr.io/aquasecurity/trivy-db:2"},
		},
		URLDetection: URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LogChanges: true, LiveReload: true},
		DebugConfig:  DebugConfig{Pprof: true, LogQueries: true, LogCache: true, MaxBodyLogSize: "10KB", BlockProfileRate: 1, MutexProfileFraction: 1, RuntimeEndpoints: true},
		ThirdParty:   ThirdPartySettingsConfig{Maps: ThirdPartyMapsConfig{Enabled: false, Provider: "openstreetmap", TileURL: "https://tile.openstreetmap.org/{z}/{x}/{y}.png", Attribution: "© OpenStreetMap contributors", Proxy: false, GeocoderURL: "https://nominatim.openstreetmap.org"}},
		Web: WebConfig{
			CORS:    "*",
			Headers: WebHeadersConfig{NEL: NELConfig{Enabled: true, MaxAgeSeconds: 2592000, IncludeSubdomains: true, SampleRate: 1.0}},
			Robots:  WebRobotsConfig{Allow: []string{"/", "/api"}},
		},
		SEO:      SEOConfig{Sitemap: SitemapConfig{MaxURLs: 50000}},
		Security: SecurityConfig{EncryptionKeyVersion: 1, Reports: SecurityReportsConfig{RetentionDays: 365}, Blocklists: BlocklistsConfig{Enabled: true, AutoUpdate: true, Action: "reject", LogBlocked: true}},
		// Port 0 triggers random selection in range 64000-64999 on first run
		Port:       0,
		Address:    "[::]",
		Mode:       "production",
		FQDN:       "",
		Daemonize:  false,
		PIDFile:    true,
		APIVersion: DefaultAPIVersion,
		User:       constants.InternalName,
		Group:      constants.InternalName,
		// ConfigDir, DataDir, LogDir are resolved to OS-appropriate paths at runtime
		ConfigDir: "",
		DataDir:   "",
		LogDir:    "",
		// Database defaults to SQLite; a supplied URL selects its own driver.
		Database: DatabaseConfig{
			Driver:   "sqlite",
			URL:      "",
			Name:     constants.InternalName,
			Username: constants.InternalName,
			Token:    "",
			Dir:      "",
		},
		BaseURL: "/",
		TLS: TLSConfig{
			Enabled:    false,
			Challenge:  "http-01",
			MinVersion: "1.2",
			Staging:    false,
		},
		Cors: CORSConfig{AllowedOrigins: []string{"*"}},
		Branding: BrandingConfig{
			Title:       constants.InternalName,
			Tagline:     "",
			Description: "",
			Theme:       "auto",
			AccentColor: "#007bff",
		},
		Limits: LimitsConfig{
			MaxBodySize:  "10MB",
			ReadTimeout:  "30s",
			WriteTimeout: "30s",
			IdleTimeout:  "120s",
		},
		Compression: CompressionConfig{
			Enabled: true,
			Level:   5,
			Types: []string{
				"text/html",
				"text/css",
				"text/javascript",
				"application/json",
				"application/xml",
			},
		},
		TrustedProxies: TrustedProxiesConfig{
			Additional: []string{},
		},
		I18n: I18nConfig{
			DefaultLanguage: "en",
			Supported:       i18n.SupportedLanguages(),
		},
		RateLimit: RateLimitConfig{
			Read:         RateLimitEndpointConfig{Requests: 120, Window: 60},
			Write:        RateLimitEndpointConfig{Requests: 10, Window: 60},
			Health:       RateLimitEndpointConfig{Requests: 120, Window: 60},
			Strict:       RateLimitEndpointConfig{Requests: 10, Window: 900},
			AuthFailures: RateLimitEndpointConfig{Requests: 5, Window: 900},
			GlobalBurst:  240,
		},
		Tokens: TokensConfig{MaxLinked: 25, CookieMaxAge: "8760h", IdlePurgeDays: 0},
		GeoIP: GeoIPConfig{
			Enabled: true,
			// Applied at runtime: {data_dir}/security/geoip (AI.md PART 4)
			Dir:            "",
			DenyCountries:  []string{},
			AllowCountries: []string{},
			Databases: GeoIPDatabasesConfig{
				ASN:     true,
				Country: true,
				City:    true,
				WHOIS:   true,
			},
		},
		CSRF: CSRFConfig{
			Enabled:     true,
			TokenLength: 32,
			CookieName:  "csrf_token",
			HeaderName:  "X-CSRF-Token",
			Secure:      "auto",
			ExemptPaths: []string{},
		},
		Metrics: MetricsConfig{
			Enabled:         true,
			Endpoint:        "/metrics",
			IncludeSystem:   true,
			IncludeRuntime:  true,
			Root:            MetricsRootConfig{Enabled: true},
			Loki:            MetricsLokiConfig{MaxEntries: 1000, MaxAge: "1h"},
			DurationBuckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
			SizeBuckets:     []float64{100, 1000, 10000, 100000, 1000000, 10000000},
		},
		Backup: BackupConfig{
			// Applied at runtime: {data_dir}/backups (AI.md PART 4)
			Dir:        "",
			Encryption: BackupEncryptionConfig{Enabled: false},
			Retention: BackupRetentionConfig{
				// Keep 1 daily full backup (default per spec)
				MaxBackups: 1,
				// 0 = disabled
				KeepWeekly: 0,
				// 0 = disabled
				KeepMonthly: 0,
				// 0 = disabled
				KeepYearly:   0,
				MaxTotalSize: "10%",
			},
		},
		Restore: RestoreConfig{
			MaxArchiveSize:  "20GB",
			MaxExpandedSize: "50GB",
			MaxFiles:        1000000,
			MaxPathLength:   4096,
		},
		Compliance: ComplianceConfig{Enabled: false},
		Update: UpdateConfig{
			Branch:      "stable",
			AutoInstall: false,
			DeferDays:   0,
		},
		Maintenance: MaintenanceConfig{
			SelfHealing: MaintenanceSelfHealingConfig{
				RetryInterval: "30s",
				MaxAttempts:   0,
			},
			Cleanup: MaintenanceCleanupConfig{
				DiskThreshold:    90,
				LogRetentionDays: 7,
				BackupKeepCount:  5,
			},
			Notify: MaintenanceNotifyConfig{
				OnEnter: true,
				OnExit:  true,
			},
		},
		Tor: TorConfig{
			Binary:                    "",
			UseNetwork:                false,
			AllowUserPreference:       true,
			MaxCircuits:               32,
			StartupTimeout:            60,
			CircuitTimeout:            60,
			BootstrapTimeout:          180,
			SafeLogging:               true,
			MaxStreamsPerCircuit:      100,
			CloseCircuitOnStreamLimit: true,
			BandwidthRate:             "1 MB",
			BandwidthBurst:            "2 MB",
			MaxMonthlyBandwidth:       "100 GB",
			NumIntroPoints:            3,
			VirtualPort:               80,
			ContactEmail:              "",
		},
		I2P: I2PConfig{Enabled: false, Expose: false, SAMAddress: "127.0.0.1:7656", VirtualPort: 80, InboundLength: 3, OutboundLength: 3, InboundQuantity: 5, OutboundQuantity: 5, SignatureType: 7, BootstrapTimeout: 300},
		Privacy: PrivacyConfig{
			Data: DataPolicy{
				// We do NOT sell data by default (MIT users can enable).
				Sold:           false,
				StoredOnServer: true,
				Sharing: []SharingCondition{
					{
						Condition: "analytics",
						When:      "Tracking configured (tracking.type set) AND user consents",
						Data:      "Anonymized: page views, browser type, country",
					},
					{
						Condition: "email",
						When:      "SMTP configured for sending emails",
						Data:      "Email address, message content",
					},
					{
						Condition: "user_initiated",
						When:      "User explicitly shares content (social buttons, exports)",
						Data:      "Whatever user chooses to share",
					},
				},
			},
			Retention: RetentionPolicy{
				Period:            "Resources you create are kept until they expire or you delete them with your owner token. Preferences are stored only in cookies in your browser. Operational logs are kept for up to 30 days.",
				ExportAvailable:   true,
				DeletionAvailable: true,
			},
			Consent: ConsentConfig{
				ShowUntilAcknowledged: true,
				DefaultEnabled:        true,
				Message:               "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold.",
				MessageIfSold:         "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.",
				Policy: struct {
					Text string `yaml:"text"`
					URL  string `yaml:"url"`
				}{Text: "Privacy Policy", URL: "/server/privacy"},
				Buttons: struct {
					Decline string `yaml:"decline"`
					Accept  string `yaml:"accept"`
				}{Decline: "Decline", Accept: "I Agree"},
				Position:        "bottom",
				ShowPreferences: true,
				PreferencesText: "Manage Preferences",
			},
			Cookies: CookieCategories{
				Essential: CookieCategory{
					Enabled:     true,
					Description: "Required for the site to function. Includes security tokens (CSRF) and site preferences. These cookies are strictly necessary and cannot be disabled.",
				},
				Preferences: CookieCategory{
					Enabled:     true,
					Description: "Remember your settings such as theme (dark/light), language, and UI preferences. Disabling will reset to defaults on each visit.",
				},
				Analytics: AnalyticsCookie{
					CookieCategory: CookieCategory{
						Enabled:     true,
						Description: "Help us understand how visitors use our site to improve the experience.",
					},
					DescriptionSuffixNotSold: "Analytics data is anonymized and never sold.",
					DescriptionSuffixSold:    "Analytics data may be shared with third parties.",
				},
			},
			ThirdParty: ThirdPartyConfig{Services: []ThirdPartyService{}},
		},
		Cache: CacheConfig{
			Type:          "memory",
			URL:           "",
			Host:          "localhost",
			Port:          6379,
			Username:      "",
			Password:      "",
			DB:            0,
			TLS:           false,
			TLSSkipVerify: false,
			PoolSize:      10,
			MinIdle:       2,
			Timeout:       "5s",
			Prefix:        constants.InternalName + ":",
			TTL:           "1h",
		},
		Notifications: NotificationsConfig{
			WebUI: WebUINotificationsConfig{
				Position:        "top-right",
				Duration:        3,
				WarningDuration: 5,
			},
			Email: EmailNotificationsConfig{
				SMTP: SMTPConfig{
					// empty = auto-detect on startup
					Host:     "",
					Port:     587,
					Username: "",
					Password: "",
					TLS:      "auto",
				},
				From: EmailFromConfig{
					// default: branding title
					Name: "",
					// default: no-reply@{fqdn}
					Email: "",
				},
				Events: EmailEventsConfig{
					Startup:          false,
					Shutdown:         false,
					BackupComplete:   false,
					BackupFailed:     true,
					SSLExpiring:      true,
					SSLRenewed:       false,
					SSLRenewalFailed: true,
					SecurityAlert:    true,
					SchedulerError:   true,
					UpdateAvailable:  false,
					UpdateInstalled:  true,
					UpdateFailed:     true,
					UpdateStaged:     true,
				},
			},
		},
		Contact: ContactConfig{
			Admin:    ContactRoleConfig{Email: ""},
			Security: ContactRoleConfig{Email: ""},
			Abuse:    ContactRoleConfig{Email: ""},
			DPO:      DPOContactConfig{},
			General:  ContactRoleConfig{Email: ""},
		},
		Tracking: TrackingConfig{
			Type: "",
			ID:   "",
			URL:  "",
		},
		Pages: PagesConfig{
			Contact: ContactPageConfig{
				Enabled:        true,
				Captcha:        "simple",
				Antispam:       AntispamConfig{Honeypot: true, MinFillSeconds: 3, MaxAgeSeconds: 43200, PerIP: 5, PerEmail: 3, Global: 60, Window: "1h", MaxLinks: 10, RejectMarkup: true, BlockedWords: []string{}, BlockedEmailDomains: []string{}},
				SuccessMessage: "Thank you for your message. We'll respond soon.",
			},
			Help: HelpPageConfig{Content: "", MCP: DefaultMCPHelpContent},
		},
		ReverseWHOIS: ReverseWHOISConfig{Provider: "", MaxResults: 100},
		Logs:         DefaultLogsConfig(),
		Scheduler: SchedulerConfig{
			Timezone:      "America/New_York",
			CatchUpWindow: "1h",
			MaxRetries:    3,
			RetryDelay:    "5m",
			Backoff:       "exponential",
			Tasks: map[string]TaskConfig{
				"ssl_renewal":      {Schedule: "0 3 * * *", Enabled: true},
				"geoip_update":     {Schedule: "0 3 * * 0", Enabled: true},
				"blocklist_update": {Schedule: "0 4 * * *", Enabled: true, RetryOnFail: boolPtr(true), RetryDelay: "1h"},
				"cve_update":       {Schedule: "0 5 * * *", Enabled: true, RetryOnFail: boolPtr(true), RetryDelay: "5m"},
				"update_check":     {Schedule: "0 6 * * *", Enabled: true},
				"token_cleanup":    {Schedule: "@every 15m", Enabled: true},
				"log_rotation":     {Schedule: "0 0 * * *", Enabled: true},
				"backup_daily": {
					Schedule: "0 2 * * *",
					Enabled:  true,
					Verify:   true,
					Retention: &BackupRetentionConfig{
						MaxBackups:   1,
						KeepWeekly:   0,
						KeepMonthly:  0,
						KeepYearly:   0,
						MaxTotalSize: "10%",
					},
				},
				"backup_hourly":    {Schedule: "@hourly", Enabled: false},
				"healthcheck_self": {Schedule: "@every 5m", Enabled: true},
				"tor_health":       {Schedule: "@every 10m", Enabled: true, RestartOnFail: true},
				"i2p_health":       {Schedule: "@every 10m", Enabled: false},
			},
		},
		Debug: false,
		// auto-generated on first run
		ServerToken: "",
	}
}

// LoadServerConfig reads server.yml from the specified directory
func LoadServerConfig(configDir string) (*ServerConfig, error) {
	if configDir == "" {
		return nil, fmt.Errorf("config directory not specified")
	}
	cfgMigrationFailed.Delete(configDir)
	if err := secureConfigDir(configDir); err != nil {
		return nil, err
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secretsMalformed, secretsLine := secretsFileMalformed(secretsPath)
	_, hasLastGoodSecrets := dropinLastGood.Load(secretsPath)
	if secretsMalformed {
		if !hasLastGoodSecrets {
			logSecretsFileError(secretsLine)
		}
	}
	if !secretsMalformed {
		if err := secureConfigSource(secretsPath); err != nil {
			return nil, fmt.Errorf("unusable secrets.yml: %w", err)
		}
	}

	configPath := filepath.Join(configDir, "server.yml")

	// Auto-migrate a legacy server.yaml to server.yml (AI.md PART 5 "Migration":
	// "If server.yaml found, auto-migrate to server.yml on startup"). Only runs
	// when server.yml is absent so an existing server.yml is never overwritten.
	_, configStatErr := os.Stat(configPath)
	databaseConfigFirstRun := os.IsNotExist(configStatErr)
	if databaseConfigFirstRun {
		legacyPath := filepath.Join(configDir, "server.yaml")
		if _, legacyErr := os.Stat(legacyPath); legacyErr == nil {
			if renameErr := os.Rename(legacyPath, configPath); renameErr != nil {
				return nil, fmt.Errorf("migrate server.yaml to server.yml: %w", renameErr)
			}
			databaseConfigFirstRun = false
		}
	}
	generatedServerToken := false

	// Persist generated and init-only values before loading the merged config.
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		existingToken, tokenErr := readOperatorToken(secretsPath)
		if tokenErr != nil {
			return nil, tokenErr
		}
		generatedServerToken = existingToken == ""
		if genErr := GenerateDefaultConfig(configDir); genErr != nil {
			return nil, fmt.Errorf("failed to write default config: %w", genErr)
		}
	}
	if err := secureConfigSource(configPath); err != nil {
		return nil, fmt.Errorf("unusable server.yml: %w", err)
	}
	if !secretsMalformed {
		if migrationErr := migrateConfigLayout(configDir); migrationErr != nil {
			fmt.Printf("WARNING: config area migration skipped: %v\n", migrationErr)
			if strings.Contains(migrationErr.Error(), "config_conflict") {
				cfgMigrationFailed.Store(configDir, "config_conflict")
			} else if strings.Contains(migrationErr.Error(), "config_migration_failed") {
				cfgMigrationFailed.Store(configDir, "config_migration_failed")
			}
		}
	}

	data, err := mergedConfigYAML(configDir, Default(), true)
	if err != nil {
		return nil, err
	}
	var httpPort, httpsPort int
	data, httpPort, httpsPort = normalizeServerPort(data)

	// Parse YAML — server.yml uses a top-level server: wrapper (AI.md PART 5).
	// The web: sibling section is merged into cfg.Web after unmarshaling.
	cfgDefault := Default()
	cf := ConfigFile{Server: *cfgDefault, Web: cfgDefault.Web, Update: cfgDefault.Update, Output: &cfgDefault.Output}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&cf); err != nil {
		fmt.Printf("WARNING: invalid configuration structure or value; using defaults\n")
		cfgDefault = Default()
		cf = ConfigFile{Server: *cfgDefault, Web: cfgDefault.Web, Update: cfgDefault.Update, Output: &cfgDefault.Output}
		httpPort, httpsPort = 0, 0
	}
	cfg := &cf.Server
	cfg.ConfigExtra = cf.Extra
	cfg.LegacyAppSecrets = legacyAppSecrets(data)
	if migrationReason, ok := cfgMigrationFailed.Load(configDir); ok {
		cfg.ConfigConflict = migrationReason == "config_conflict"
		cfg.ConfigMigrationFailed = migrationReason == "config_migration_failed"
	}
	cfg.Update = cf.Update
	if cf.Output != nil {
		cfg.Output = *cf.Output
	}
	if generatedServerToken {
		cfg.GeneratedSecrets = append(cfg.GeneratedSecrets, "server.token")
	}
	cfg.secretsFileMalformed = secretsMalformed
	cfg.SecretsUnreadable = secretsMalformed && !hasLastGoodSecrets
	if cfg.SecretsUnreadable {
		clearUnavailableSecrets(cfg)
	}
	if err := normalizeI18nConfig(&cfg.I18n); err != nil {
		fmt.Printf("WARNING: invalid server.i18n configuration: %v; using defaults\n", err)
		cfg.I18n = Default().I18n
	}
	cfg.HTTPPort, cfg.HTTPSPort = httpPort, httpsPort
	if cfg.HTTPPort == 0 && cfg.HTTPSPort == 0 && cfg.Port > 0 {
		cfg.HTTPPort, cfg.HTTPSPort = classifySinglePort(cfg.Port)
	}
	// Propagate web: section into ServerConfig so handlers can access cfg.Web.
	cfg.Web = cf.Web
	cfg.Cors.AllowedOrigins = ParseCORSOrigins(cfg.Web.CORS)
	cfg.CLI = cf.CLI
	if cfg.CLI.BinaryDownload.Dir == "" {
		cfg.CLI.BinaryDownload.Dir = filepath.Join(cfg.DataDir, "cli")
	}
	serverToken := cfg.ServerToken
	serverEncryptionKey := cfg.Security.EncryptionKey
	if !secretsMalformed {
		secretToken, secretErr := readOperatorToken(secretsPath)
		if secretErr != nil {
			fmt.Printf("WARNING: ignoring invalid secrets.yml operator token\n")
		}
		if secretToken != "" {
			cfg.ServerToken = secretToken
		}
		secretEncryptionKey, secretErr := readEncryptionKey(secretsPath)
		if secretErr != nil {
			fmt.Printf("WARNING: ignoring invalid secrets.yml encryption key\n")
		}
		if secretEncryptionKey != "" {
			cfg.Security.EncryptionKey = secretEncryptionKey
		}
		metricTokens, metricErr := readMetricsTokens(secretsPath)
		if metricErr != nil {
			fmt.Printf("WARNING: ignoring invalid secrets.yml metrics tokens\n")
		}
		if metricTokens.Prometheus != "" {
			cfg.Metrics.Auth.Tokens.Prometheus = metricTokens.Prometheus
		}
		if metricTokens.Grafana != "" {
			cfg.Metrics.Auth.Tokens.Grafana = metricTokens.Grafana
		}
		if metricTokens.Loki != "" {
			cfg.Metrics.Auth.Tokens.Loki = metricTokens.Loki
		}
	}
	if !secretsMalformed && (serverToken != "" || serverEncryptionKey != "") {
		if saveErr := cfg.SaveSecrets(configDir); saveErr != nil {
			return nil, fmt.Errorf("migrate secrets to secrets.yml: %w", saveErr)
		}
	}

	// Set config dir if not specified
	if cfg.ConfigDir == "" {
		cfg.ConfigDir = configDir
	}
	warnDatabaseInitEnvironment(cfg)
	if environmentURL := strings.TrimSpace(os.Getenv("CACHE_URL")); environmentURL != "" && cfg.Cache.URL != "" && environmentURL != cfg.Cache.URL {
		logDatabaseConfigWarning("cache-url-init-only", "WARN: CACHE_URL differs from saved cache.url and is ignored")
	}
	databaseSeeded := false
	if cfg.Database.URL == "" && databaseConfigFirstRun {
		if environmentURL := strings.TrimSpace(os.Getenv("DATABASE_URL")); environmentURL != "" {
			cfg.Database.URL = environmentURL
			cfg.Database.Driver = strings.TrimSpace(os.Getenv("DATABASE_DRIVER"))
			if cfg.Database.Driver == "" {
				parsed, parseErr := url.Parse(environmentURL)
				if parseErr == nil && (parsed.Scheme == "libsql" || parsed.Scheme == "https" || parsed.Scheme == "http") {
					cfg.Database.Driver = "libsql"
				} else {
					cfg.Database.Driver = "sqlite"
				}
			}
			databaseSeeded = true
		}
	}
	if normalizeDatabaseURL(cfg) {
		databaseSeeded = true
	}
	if databaseSeeded && !secretsMalformed {
		persistErr := SetConfigValue(configDir, "db.url", cfg.Database.URL)
		if persistErr == nil && cfg.Database.Driver != "" {
			persistErr = SetConfigValue(configDir, "db.driver", cfg.Database.Driver)
		}
		if persistErr == nil && cfg.Database.Token != "" {
			persistErr = cfg.SaveSecrets(configDir)
		}
		if persistErr != nil {
			log.Printf("WARN: could not persist the normalized database connection; continuing with in-memory configuration")
		}
	}

	// Auto-generate server token on first run if absent
	if cfg.ServerToken == "" && !secretsMalformed {
		tok, err := GenerateToken()
		if err != nil {
			return nil, fmt.Errorf("generate server token: %w", err)
		}
		cfg.ServerToken = tok
		cfg.GeneratedSecrets = append(cfg.GeneratedSecrets, "server.token")
		// Persist the token to secrets.yml; Save also removes a legacy server.yml copy.
		if saveErr := cfg.SaveSecrets(configDir); saveErr != nil {
			// Non-fatal: token still works this session but won't persist
			log.Printf("WARN: could not persist server token: %v", saveErr)
		}
	}
	cfg.ServerTokenInvalid = cfg.ServerToken != "" && !validOperatorToken(cfg.ServerToken)
	if cfg.ServerTokenInvalid {
		invalidServerTokenLogged.Do(func() {
			log.Printf("ERROR: invalid configuration key server.token; operator authentication is disabled")
		})
	}

	// Generate the AES-256-GCM key into secrets.yml before serving requests.
	if cfg.Security.EncryptionKey == "" && !secretsMalformed {
		secret, err := GenerateEncryptionKey()
		if err != nil {
			return nil, fmt.Errorf("generate encryption key: %w", err)
		}
		cfg.Security.EncryptionKey = secret
		cfg.GeneratedSecrets = append(cfg.GeneratedSecrets, "server.security.encryption_key")
		if saveErr := cfg.SaveSecrets(configDir); saveErr != nil {
			return nil, fmt.Errorf("persist encryption key: %w", saveErr)
		}
	}
	metricsSecretsChanged := false
	for _, item := range []struct {
		key   string
		token *string
	}{
		{key: "prometheus", token: &cfg.Metrics.Auth.Tokens.Prometheus},
		{key: "grafana", token: &cfg.Metrics.Auth.Tokens.Grafana},
		{key: "loki", token: &cfg.Metrics.Auth.Tokens.Loki},
	} {
		if secretsMalformed {
			break
		}
		token := item.token
		if *token != "" {
			continue
		}
		generated, err := GenerateMetricsToken()
		if err != nil {
			return nil, fmt.Errorf("generate metrics service token: %w", err)
		}
		*token = generated
		cfg.GeneratedSecrets = append(cfg.GeneratedSecrets, "metrics.auth.tokens."+item.key)
		metricsSecretsChanged = true
	}
	if metricsSecretsChanged {
		if saveErr := cfg.SaveSecrets(configDir); saveErr != nil {
			return nil, fmt.Errorf("persist metrics service tokens: %w", saveErr)
		}
	}
	var webhookSecrets []string
	if !secretsMalformed {
		webhookSecrets, err = ensureWebhookSecrets(cfg)
	} else {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	cfg.GeneratedSecrets = append(cfg.GeneratedSecrets, webhookSecrets...)
	if len(webhookSecrets) > 0 {
		if saveErr := cfg.SaveSecrets(configDir); saveErr != nil {
			return nil, fmt.Errorf("persist contact webhook secrets: %w", saveErr)
		}
	}
	if err := normalizeDNSCredentialSecrets(configDir, cfg); err != nil {
		return nil, fmt.Errorf("normalize DNS credential settings: %w", err)
	}

	// Validate paths
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return cfg, nil
}

// ParseCORSOrigins converts the canonical web.cors policy to runtime list form.
func ParseCORSOrigins(policy string) []string {
	if strings.TrimSpace(policy) == "" {
		return []string{""}
	}
	var origins []string
	for _, origin := range strings.Split(policy, ",") {
		origin = strings.TrimSpace(origin)
		if origin != "" {
			origins = append(origins, origin)
		}
	}
	if len(origins) == 0 {
		return []string{""}
	}
	return origins
}

func secretsFileMalformed(path string) (bool, int) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false, 0
	}
	if err != nil {
		return true, 1
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		line := 1
		message := err.Error()
		if marker := strings.Index(message, "line "); marker >= 0 {
			start := marker + len("line ")
			end := start
			for end < len(message) && message[end] >= '0' && message[end] <= '9' {
				end++
			}
			if end > start {
				if parsed, parseErr := strconv.Atoi(message[start:end]); parseErr == nil {
					line = parsed
				}
			}
		}
		return true, line
	}
	if root == nil {
		return false, 0
	}
	if !secretValuesHaveExpectedTypes(root) {
		return true, 1
	}
	return false, 0
}

func clearUnavailableSecrets(cfg *ServerConfig) {
	cfg.ServerToken = ""
	cfg.Database.Token = ""
	cfg.Database.Password = ""
	cfg.Security.EncryptionKey = ""
	cfg.Metrics.Auth.Tokens = MetricsTokens{}
	cfg.Cache.Username = ""
	cfg.Cache.Password = ""
	cfg.Pages.Contact.CaptchaSecretKey = ""
	cfg.Notifications.Email.SMTP.Username = ""
	cfg.Notifications.Email.SMTP.Password = ""
	cfg.Logs.Remote.Loki.Auth.BearerToken = ""
	cfg.Logs.Remote.Loki.Auth.Username = ""
	cfg.Logs.Remote.Loki.Auth.Password = ""
	cfg.ReverseWHOIS.APIKey = ""
	cfg.Contact.Admin.Webhooks = ContactWebhooksConfig{}
	cfg.Contact.Security.Webhooks = ContactWebhooksConfig{}
	cfg.Contact.Abuse.Webhooks = ContactWebhooksConfig{}
	cfg.Contact.General.Webhooks = ContactWebhooksConfig{}
	for key := range cfg.TLS.LetsEncrypt.DNSCredentials {
		if key != DNSUpdateTSIGFileKey {
			delete(cfg.TLS.LetsEncrypt.DNSCredentials, key)
		}
	}
	for _, raw := range []*string{&cfg.Cache.URL, &cfg.Database.URL} {
		parsed, err := url.Parse(*raw)
		if !urlHasCredentials(*raw) {
			continue
		}
		if err != nil || parsed.Scheme == "" {
			*raw = ""
			continue
		}
		parsed.User = nil
		query := parsed.Query()
		for key := range query {
			switch strings.ToLower(key) {
			case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
				query.Del(key)
			}
		}
		parsed.RawQuery = query.Encode()
		*raw = parsed.String()
	}
}

func secretValuesHaveExpectedTypes(values map[string]any) bool {
	stringKeys := map[string]bool{"token": true, "encryption_key": true, "password": true, "smtp_password": true, "database_token": true, "captcha_secret_key": true, "api_key": true, "encryption_password": true, "bearer_token": true, "username": true, "push": true, "pull": true, "secret": true}
	for key, value := range values {
		if stringKeys[key] {
			if _, ok := value.(string); !ok {
				return false
			}
		}
		if child, ok := value.(map[string]any); ok && !secretValuesHaveExpectedTypes(child) {
			return false
		}
	}
	return true
}

func normalizeDatabaseURL(cfg *ServerConfig) bool {
	if cfg == nil || strings.TrimSpace(cfg.Database.URL) == "" {
		return false
	}
	parsed, err := url.Parse(cfg.Database.URL)
	if err != nil || (strings.ToLower(parsed.Scheme) != "libsql" && strings.ToLower(parsed.Scheme) != "https" && strings.ToLower(parsed.Scheme) != "http") {
		return false
	}
	query := parsed.Query()
	changed := false
	for key := range query {
		switch strings.ToLower(key) {
		case "authtoken", "auth_token", "jwt":
			continue
		default:
			logDatabaseConfigWarning("libsql-url-option:"+strings.ToLower(key), fmt.Sprintf("WARN: database URL option %q is not accepted for libSQL and was removed", key))
			query.Del(key)
			changed = true
		}
	}
	for key, values := range query {
		switch strings.ToLower(key) {
		case "authtoken", "auth_token", "jwt":
			if len(values) > 0 && cfg.Database.Token == "" {
				cfg.Database.Token = values[0]
			} else if len(values) > 0 {
				logDatabaseConfigWarning("token-conflict", fmt.Sprintf("WARN: database URL parameter %q conflicts with db.token; dropping URL value", key))
			}
			query.Del(key)
			changed = true
		}
	}
	if changed {
		parsed.RawQuery = query.Encode()
		cfg.Database.URL = parsed.String()
	}
	return changed
}

func logDatabaseConfigWarning(key, message string) {
	if _, loaded := databaseConfigWarnings.LoadOrStore(key, struct{}{}); !loaded {
		log.Print(message)
	}
}

func warnDatabaseInitEnvironment(cfg *ServerConfig) {
	if cfg == nil {
		return
	}
	if value := strings.TrimSpace(os.Getenv("DATABASE_URL")); value != "" && value != cfg.Database.URL {
		logDatabaseConfigWarning("database-url-init-only", "WARN: DATABASE_URL differs from saved db.url and is ignored")
	}
	fields := []struct {
		name  string
		value string
		saved string
	}{
		{"DB_TYPE", strings.TrimSpace(os.Getenv("DB_TYPE")), cfg.Database.Driver},
		{"DB_HOST", strings.TrimSpace(os.Getenv("DB_HOST")), cfg.Database.Host},
		{"DB_PORT", strings.TrimSpace(os.Getenv("DB_PORT")), cfg.Database.Port},
		{"DB_NAME", strings.TrimSpace(os.Getenv("DB_NAME")), cfg.Database.Name},
		{"DB_USER", strings.TrimSpace(os.Getenv("DB_USER")), cfg.Database.Username},
		{"DB_PASSWORD", os.Getenv("DB_PASSWORD"), cfg.Database.Password},
		{"DB_TOKEN", os.Getenv("DB_TOKEN"), cfg.Database.Token},
		{"DATABASE_DRIVER", strings.TrimSpace(os.Getenv("DATABASE_DRIVER")), cfg.Database.Driver},
	}
	for _, field := range fields {
		different := field.value != field.saved
		if field.name == "DB_TYPE" || field.name == "DATABASE_DRIVER" {
			different = normalizeDatabaseDriver(field.value) != normalizeDatabaseDriver(field.saved)
		}
		if field.value != "" && different {
			logDatabaseConfigWarning("database-init-only:"+field.name, "WARN: "+field.name+" differs from saved database settings and is ignored")
		}
	}
}

func logSecretsFileError(line int) {
	if line < 1 {
		line = 1
	}
	if _, loaded := secretsFileErrors.LoadOrStore("secrets.yml", struct{}{}); !loaded {
		log.Printf("ERROR: secrets.yml is unreadable at line %d; secrets are unavailable", line)
	}
}

func validOperatorToken(token string) bool {
	if len(token) != len("adm_")+32 || !strings.HasPrefix(token, "adm_") {
		return false
	}
	for _, char := range token[len("adm_"):] {
		if !strings.ContainsRune(tokenAlphabet, char) {
			return false
		}
	}
	return true
}

func ensureWebhookSecrets(cfg *ServerConfig) ([]string, error) {
	if cfg == nil {
		return nil, nil
	}
	roles := []struct {
		name string
		cfg  *ContactRoleConfig
	}{{"admin", &cfg.Contact.Admin}, {"security", &cfg.Contact.Security}, {"abuse", &cfg.Contact.Abuse}, {"general", &cfg.Contact.General}}
	var generated []string
	for _, role := range roles {
		roleConfig := role.cfg
		webhooks := &roleConfig.Webhooks
		for _, item := range []struct {
			name   string
			url    *string
			secret *string
		}{
			{"telegram", &webhooks.Telegram, &webhooks.TelegramSecret},
			{"discord", &webhooks.Discord, &webhooks.DiscordSecret},
			{"slack", &webhooks.Slack, &webhooks.SlackSecret},
			{"mattermost", &webhooks.Mattermost, &webhooks.MattermostSecret},
			{"pushover", &webhooks.Pushover, &webhooks.PushoverSecret},
			{"gotify", &webhooks.Gotify, &webhooks.GotifySecret},
			{"generic", &webhooks.Generic, &webhooks.GenericSecret},
		} {
			if strings.TrimSpace(*item.url) == "" || strings.TrimSpace(*item.secret) != "" {
				continue
			}
			secret, err := GenerateWebhookSecret()
			if err != nil {
				return nil, fmt.Errorf("generate contact webhook secret: %w", err)
			}
			*item.secret = secret
			generated = append(generated, "server.contact."+role.name+".webhooks."+item.name+"_secret")
		}
	}
	return generated, nil
}

func yamlHasI2PEnabled(data []byte) bool {
	var root yaml.Node
	if yaml.Unmarshal(data, &root) != nil || len(root.Content) == 0 {
		return false
	}
	nodeValue := func(n *yaml.Node, key string) *yaml.Node {
		if n == nil || n.Kind != yaml.MappingNode {
			return nil
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				return n.Content[i+1]
			}
		}
		return nil
	}
	server := nodeValue(root.Content[0], "server")
	i2p := nodeValue(server, "i2p")
	return nodeValue(i2p, "enabled") != nil
}

func isApplicationContainer() bool {
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" || os.Getenv("SVDIR") != "" || os.Getenv("S6_LOGGING") != "" {
		return false
	}
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		return false
	}
	manager := svcmgr.DetectServiceManager()
	if manager == "systemd" || manager == "openrc" || manager == "runit" || manager == "s6" {
		return false
	}
	return svcmgr.IsContainer()
}

// Validate validates the configuration. Invalid settings are warned about and
// replaced with safe defaults; startup is never blocked on config (AI.md PART 12).
func (c *ServerConfig) Validate() error {
	c.Database.InvalidReason = validateDatabaseTLS(c.Database, c.ConfigDir)
	if c.Database.InvalidReason != "" {
		logDatabaseConfigWarning("invalid-database-tls", "ERROR: "+c.Database.InvalidReason)
	}
	if c.Data.CVE.Source == "" {
		c.Data.CVE.Source = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	if c.Data.Trivy.Source == "" {
		c.Data.Trivy.Source = "ghcr.io/aquasecurity/trivy-db:2"
	}
	if c.URLDetection.MinSamples < 1 || c.URLDetection.MinSamples > 1000 {
		log.Printf("WARN: invalid url_detection.min_samples %d; using 3", c.URLDetection.MinSamples)
		c.URLDetection.MinSamples = 3
	}
	window, windowErr := time.ParseDuration(c.URLDetection.SampleWindow)
	if windowErr != nil || window < time.Minute || window > 24*time.Hour {
		log.Printf("WARN: invalid url_detection.sample_window %q; using 5m", c.URLDetection.SampleWindow)
		c.URLDetection.SampleWindow = "5m"
	}
	if c.DebugConfig.MaxBodyLogSize == "" {
		c.DebugConfig.MaxBodyLogSize = "10KB"
	} else if size, sizeErr := parseByteSize(c.DebugConfig.MaxBodyLogSize); sizeErr != nil || size < 1 {
		log.Printf("WARN: invalid debug.max_body_log_size %q; using 10KB", c.DebugConfig.MaxBodyLogSize)
		c.DebugConfig.MaxBodyLogSize = "10KB"
	}
	if c.DebugConfig.BlockProfileRate < 0 {
		log.Printf("WARN: invalid debug.block_profile_rate %d; using 1", c.DebugConfig.BlockProfileRate)
		c.DebugConfig.BlockProfileRate = 1
	}
	if c.DebugConfig.MutexProfileFraction < 0 {
		log.Printf("WARN: invalid debug.mutex_profile_fraction %d; using 1", c.DebugConfig.MutexProfileFraction)
		c.DebugConfig.MutexProfileFraction = 1
	}
	if c.ThirdParty.Maps.Provider != "openstreetmap" && c.ThirdParty.Maps.Provider != "custom" {
		log.Printf("WARN: invalid third_party.maps.provider %q; using openstreetmap", c.ThirdParty.Maps.Provider)
		c.ThirdParty.Maps.Provider = "openstreetmap"
	}
	if c.ThirdParty.Maps.TileURL == "" {
		c.ThirdParty.Maps.TileURL = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
	} else if err := validateMapURL(c.ThirdParty.Maps.TileURL, true); err != nil {
		log.Printf("WARN: invalid third_party.maps.tile_url; using OpenStreetMap default")
		c.ThirdParty.Maps.TileURL = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
	}
	if c.ThirdParty.Maps.GeocoderURL == "" {
		c.ThirdParty.Maps.GeocoderURL = "https://nominatim.openstreetmap.org"
	} else if err := validateMapURL(c.ThirdParty.Maps.GeocoderURL, false); err != nil {
		log.Printf("WARN: invalid third_party.maps.geocoder_url; using Nominatim default")
		c.ThirdParty.Maps.GeocoderURL = "https://nominatim.openstreetmap.org"
	}
	provider := strings.ToLower(strings.TrimSpace(c.ReverseWHOIS.Provider))
	switch provider {
	case "", "securitytrails", "whoxy", "viewdns":
		c.ReverseWHOIS.Provider = provider
	default:
		log.Printf("WARN: invalid reverse_whois.provider %q; using the lower-layer value or empty default", c.ReverseWHOIS.Provider)
		c.ReverseWHOIS.Provider = ""
	}
	if c.ReverseWHOIS.MaxResults <= 0 {
		log.Printf("WARN: invalid reverse_whois.max_results %d; using 100", c.ReverseWHOIS.MaxResults)
		c.ReverseWHOIS.MaxResults = 100
	}
	if c.Security.Blocklists.Action == "" {
		c.Security.Blocklists.Action = "reject"
	}
	if c.Security.Blocklists.Action != "reject" && c.Security.Blocklists.Action != "drop" {
		fmt.Printf("WARN: invalid server.security.blocklists.action %q — using reject\n", c.Security.Blocklists.Action)
		c.Security.Blocklists.Action = "reject"
	}
	seenBlocklists := make(map[string]struct{}, len(c.Security.Blocklists.ExtraSources))
	validBlocklists := make([]BlocklistSourceConfig, 0, len(c.Security.Blocklists.ExtraSources))
	for _, source := range c.Security.Blocklists.ExtraSources {
		invalid := ""
		if !validBlocklistID(source.ID) || source.ID == "firehol_level1" {
			invalid = fmt.Sprintf("invalid or reserved source id %q", source.ID)
		}
		if _, exists := seenBlocklists[source.ID]; exists && invalid == "" {
			invalid = fmt.Sprintf("duplicate source id %q", source.ID)
		}
		if source.Type != "ip" && source.Type != "domain" && invalid == "" {
			invalid = fmt.Sprintf("source %q type must be ip or domain", source.ID)
		}
		u, err := url.Parse(source.URL)
		if (err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil) && invalid == "" {
			invalid = fmt.Sprintf("source %q URL must be HTTPS without userinfo", source.ID)
		}
		if source.Format != "" && source.Format != "auto" && source.Format != "plain" && source.Format != "cidr" && source.Format != "hosts" && invalid == "" {
			invalid = fmt.Sprintf("source %q has invalid format %q", source.ID, source.Format)
		}
		if (source.Format == "cidr" || source.Format == "hosts") && source.Type != "ip" && invalid == "" {
			invalid = fmt.Sprintf("source %q format %q requires type ip", source.ID, source.Format)
		}
		if invalid != "" {
			fmt.Printf("WARN: invalid server.security.blocklists.extra_sources entry — ignoring it: %s\n", invalid)
			continue
		}
		seenBlocklists[source.ID] = struct{}{}
		validBlocklists = append(validBlocklists, source)
	}
	c.Security.Blocklists.ExtraSources = validBlocklists
	remoteDefaults := DefaultLogsConfig().Remote
	if err := validateRemoteLogs(RemoteLogsConfig{Loki: c.Logs.Remote.Loki}, c.ConfigDir); err != nil {
		fmt.Printf("WARN: invalid log.remote.loki configuration: %v — using defaults\n", err)
		c.Logs.Remote.Loki = remoteDefaults.Loki
	}
	if err := validateRemoteLogs(RemoteLogsConfig{Syslog: c.Logs.Remote.Syslog}, c.ConfigDir); err != nil {
		fmt.Printf("WARN: invalid log.remote.syslog configuration: %v — using defaults\n", err)
		c.Logs.Remote.Syslog = remoteDefaults.Syslog
	}
	// Port range — warn and reset to 0 (random assignment on first run) if invalid.
	if c.Port < 0 || c.Port > 65535 {
		fmt.Printf("WARN: invalid port %d — resetting to 0 (random assignment)\n", c.Port)
		c.Port = 0
	}

	// Mode validation — warn and default to production; never fail startup (AI.md PART 12).
	if c.Mode != "" && c.Mode != "production" && c.Mode != "development" && c.Mode != "debug" {
		log.Printf("WARN: invalid mode %q — defaulting to production", c.Mode)
		c.Mode = "production"
	}

	// Backup retention validation (warn, don't error - server must start per spec)
	if c.Backup.Retention.MaxBackups <= 0 {
		// Warn and use default
		c.Backup.Retention.MaxBackups = 1
	}
	if c.Backup.Retention.KeepWeekly < 0 {
		c.Backup.Retention.KeepWeekly = 0
	}
	if c.Backup.Retention.KeepMonthly < 0 {
		c.Backup.Retention.KeepMonthly = 0
	}
	if c.Backup.Retention.KeepYearly < 0 {
		c.Backup.Retention.KeepYearly = 0
	}
	if strings.TrimSpace(c.Restore.MaxArchiveSize) == "" {
		c.Restore.MaxArchiveSize = "20GB"
	} else if _, err := parseByteSize(c.Restore.MaxArchiveSize); err != nil {
		fmt.Printf("WARN: invalid restore.max_archive_size %q — using 20GB\n", c.Restore.MaxArchiveSize)
		c.Restore.MaxArchiveSize = "20GB"
	}
	if strings.TrimSpace(c.Restore.MaxExpandedSize) == "" {
		c.Restore.MaxExpandedSize = "50GB"
	} else if _, err := parseByteSize(c.Restore.MaxExpandedSize); err != nil {
		fmt.Printf("WARN: invalid restore.max_expanded_size %q — using 50GB\n", c.Restore.MaxExpandedSize)
		c.Restore.MaxExpandedSize = "50GB"
	}
	if c.Restore.MaxFiles < 1 {
		if c.Restore.MaxFiles < 0 {
			fmt.Printf("WARN: invalid restore.max_files %d — using 1000000\n", c.Restore.MaxFiles)
		}
		c.Restore.MaxFiles = 1000000
	}
	if c.Restore.MaxPathLength < 1 {
		if c.Restore.MaxPathLength < 0 {
			fmt.Printf("WARN: invalid restore.max_path_length %d — using 4096\n", c.Restore.MaxPathLength)
		}
		c.Restore.MaxPathLength = 4096
	}

	// Compliance mode validation
	// Compliance mode prompts for backup encryption when a backup is created.

	// Update branch validation (AI.md PART 22)
	switch strings.ToLower(strings.TrimSpace(c.Update.Branch)) {
	case "stable", "beta", "devel":
		c.Update.Branch = strings.ToLower(strings.TrimSpace(c.Update.Branch))
	case "daily", "rolling", "dev", "development":
		c.Update.Branch = "devel"
	default:
		c.Update.Branch = "stable"
	}
	if c.Update.DeferDays < 0 || c.Update.DeferDays > 365 {
		c.Update.DeferDays = 0
	}

	// An omitted API version uses the project default.
	if c.APIVersion == "" {
		c.APIVersion = DefaultAPIVersion
	}

	return nil
}

func validateDatabaseTLS(cfg DatabaseConfig, configDir string) string {
	driver := normalizeDatabaseDriver(cfg.Driver)
	if cfg.URL != "" {
		if selected, _, _ := databaseConnection(cfg.Driver, cfg.URL, ""); selected != "" {
			driver = selected
		}
	}
	if driver == "libsql" || (cfg.SSLCA == "" && cfg.SSLCert == "" && cfg.SSLKey == "" && cfg.SSLMode == "") {
		return ""
	}
	if (cfg.SSLCert == "") != (cfg.SSLKey == "") {
		return "db.ssl_cert and db.ssl_key must be configured together"
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.SSLMode))
	if cfg.URL != "" {
		if parsed, err := url.Parse(cfg.URL); err == nil && parsed.RawQuery != "" {
			query := parsed.Query()
			switch driver {
			case "postgres":
				if value := query.Get("sslmode"); value != "" {
					mode = strings.ToLower(value)
				}
			case "mysql":
				if value := query.Get("tls"); value != "" {
					mode = mysqlTLSMode(value)
				} else if value := query.Get("ssl"); value != "" {
					mode = mysqlTLSMode(value)
				}
			case "mssql":
				if value := query.Get("encrypt"); value != "" {
					if strings.EqualFold(value, "false") || strings.EqualFold(value, "disable") {
						mode = "disable"
					} else {
						mode = "require"
					}
				}
			}
		}
	}
	if driver == "postgres" && mode == "allow" {
		mode = "prefer"
	}
	if cfg.SSLCA != "" && mode == "" {
		mode = "verify-full"
	}
	if (cfg.SSLCert != "" || cfg.SSLKey != "") && mode == "" {
		mode = "require"
	}
	if mode == "disable" && (cfg.SSLCA != "" || cfg.SSLCert != "" || cfg.SSLKey != "") {
		return "db.sslmode and db.ssl_ca/db.ssl_cert/db.ssl_key cannot disable TLS while TLS files are configured"
	}
	allowed := map[string]bool{"": true, "disable": true, "prefer": true, "require": true, "verify-full": true}
	if driver == "postgres" {
		allowed["verify-ca"] = true
	}
	if !allowed[mode] {
		return "db.sslmode must be disable, prefer, require, verify-ca, or verify-full"
	}
	for _, field := range []struct{ key, name string }{{cfg.SSLCA, "db.ssl_ca"}, {cfg.SSLCert, "db.ssl_cert"}, {cfg.SSLKey, "db.ssl_key"}} {
		if field.key == "" {
			continue
		}
		if err := validateDatabaseTLSFile(configDir, field.key, field.name, field.name == "db.ssl_key"); err != nil {
			return err.Error()
		}
	}
	return ""
}

func mysqlTLSMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "false", "disabled":
		return "disable"
	case "preferred", "optional":
		return "prefer"
	case "true", "required", "skip-verify":
		return "require"
	default:
		return "invalid"
	}
}

func validateDatabaseTLSFile(configDir, name, key string, private bool) error {
	clean := filepath.Clean(name)
	if filepath.IsAbs(name) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%s must resolve inside config_dir/ssl", key)
	}
	if configDir == "" {
		return fmt.Errorf("%s requires config_dir", key)
	}
	sslDir, err := filepath.Abs(filepath.Join(configDir, "ssl"))
	if err != nil {
		return fmt.Errorf("resolve %s directory", key)
	}
	path := filepath.Join(sslDir, clean)
	realPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("%s file is unavailable", key)
	}
	realDir, err := filepath.EvalSymlinks(sslDir)
	if err != nil {
		return fmt.Errorf("%s directory is unavailable", key)
	}
	relative, err := filepath.Rel(realDir, realPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%s must resolve inside config_dir/ssl", key)
	}
	if private {
		info, err := os.Stat(realPath)
		if err != nil || info.Mode().Perm() != 0600 {
			return fmt.Errorf("%s must have mode 0600", key)
		}
	}
	return nil
}

func validateRemoteLogs(cfg RemoteLogsConfig, configDir string) error {
	if cfg.Loki.Enabled {
		u, err := url.Parse(cfg.Loki.PushURL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.HasSuffix(strings.TrimSuffix(u.Path, "/"), "/loki/api/v1/push") {
			return fmt.Errorf("log.remote.loki.push_url must end in /loki/api/v1/push")
		}
		if u.Scheme == "http" {
			ip := net.ParseIP(u.Hostname())
			if ip == nil || !ip.IsPrivate() && !ip.IsLoopback() {
				return fmt.Errorf("log.remote.loki HTTP push URLs must use a private or loopback IP")
			}
		}
		switch cfg.Loki.Auth.Type {
		case "", "none":
		case "bearer":
			if cfg.Loki.Auth.BearerToken == "" {
				return fmt.Errorf("log.remote.loki.auth.bearer_token is required for bearer auth")
			}
		case "basic":
			if cfg.Loki.Auth.Username == "" || cfg.Loki.Auth.Password == "" {
				return fmt.Errorf("log.remote.loki.auth.username and password are required for basic auth")
			}
		default:
			return fmt.Errorf("log.remote.loki.auth.type must be none, bearer, or basic")
		}
		if cfg.Loki.BatchSize < 0 || cfg.Loki.QueueCapacity < 0 {
			return fmt.Errorf("log.remote.loki batch_size and queue_capacity must not be negative")
		}
		if cfg.Loki.FlushInterval != "" {
			interval, err := time.ParseDuration(cfg.Loki.FlushInterval)
			if err != nil || interval <= 0 {
				return fmt.Errorf("log.remote.loki.flush_interval is invalid")
			}
		}
	}
	if cfg.Syslog.Enabled {
		address := strings.TrimSpace(cfg.Syslog.Address)
		if address == "" {
			return fmt.Errorf("log.remote.syslog.address is required when enabled")
		}
		host, port, splitErr := net.SplitHostPort(address)
		if splitErr == nil {
			if host == "" {
				return fmt.Errorf("log.remote.syslog.address has no host")
			}
			if port != "" {
				portNumber, portErr := strconv.Atoi(port)
				if portErr != nil || portNumber < 1 || portNumber > 65535 {
					return fmt.Errorf("log.remote.syslog.address has an invalid port")
				}
			}
		} else if net.ParseIP(strings.Trim(address, "[]")) == nil && strings.Contains(address, ":") {
			return fmt.Errorf("log.remote.syslog.address is invalid")
		}
		if cfg.Syslog.Transport != "" && cfg.Syslog.Transport != "udp" && cfg.Syslog.Transport != "tcp" && cfg.Syslog.Transport != "tls" {
			return fmt.Errorf("log.remote.syslog.transport must be udp, tcp, or tls")
		}
		facilities := map[string]bool{"kern": true, "user": true, "mail": true, "daemon": true, "auth": true, "syslog": true, "lpr": true, "news": true, "uucp": true, "clock": true, "authpriv": true, "ftp": true, "ntp": true, "audit": true, "alert": true, "clock2": true, "local0": true, "local1": true, "local2": true, "local3": true, "local4": true, "local5": true, "local6": true, "local7": true}
		if cfg.Syslog.Facility != "" && !facilities[strings.ToLower(cfg.Syslog.Facility)] {
			return fmt.Errorf("log.remote.syslog.facility is invalid")
		}
		if cfg.Syslog.QueueCapacity < 0 {
			return fmt.Errorf("log.remote.syslog.queue_capacity must not be negative")
		}
		if (cfg.Syslog.TLS.ClientCertFile == "") != (cfg.Syslog.TLS.ClientKeyFile == "") {
			return fmt.Errorf("log.remote.syslog TLS client certificate and key must be configured together")
		}
		for _, name := range []string{cfg.Syslog.TLS.CAFile, cfg.Syslog.TLS.ClientCertFile, cfg.Syslog.TLS.ClientKeyFile} {
			clean := filepath.Clean(name)
			if name != "" && (filepath.IsAbs(name) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator))) {
				return fmt.Errorf("log.remote.syslog TLS files must be relative to config_dir/ssl")
			}
		}
		sslDir, err := filepath.Abs(filepath.Join(configDir, "ssl"))
		if err != nil {
			return fmt.Errorf("resolve log.remote.syslog TLS directory")
		}
		for _, name := range []string{cfg.Syslog.TLS.CAFile, cfg.Syslog.TLS.ClientCertFile, cfg.Syslog.TLS.ClientKeyFile} {
			if name == "" {
				continue
			}
			path := filepath.Join(sslDir, name)
			realPath, resolveErr := filepath.EvalSymlinks(path)
			if resolveErr != nil {
				return fmt.Errorf("log.remote.syslog TLS file %q is unavailable", name)
			}
			realDir, dirErr := filepath.EvalSymlinks(sslDir)
			if dirErr != nil {
				return fmt.Errorf("log.remote.syslog TLS directory is unavailable")
			}
			relative, relErr := filepath.Rel(realDir, realPath)
			if relErr != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				return fmt.Errorf("log.remote.syslog TLS files must resolve inside config_dir/ssl")
			}
			if name == cfg.Syslog.TLS.ClientKeyFile {
				info, statErr := os.Stat(realPath)
				if statErr != nil || info.Mode().Perm() != 0600 {
					return fmt.Errorf("log.remote.syslog TLS client key must have mode 0600")
				}
			}
		}
	}
	return nil
}

func validBlocklistID(id string) bool {
	if len(id) < 1 || len(id) > 64 {
		return false
	}
	for i, char := range id {
		valid := char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || i > 0 && (char == '_' || char == '-')
		if !valid {
			return false
		}
	}
	return id[0] >= 'a' && id[0] <= 'z' || id[0] >= '0' && id[0] <= '9'
}

func parseByteSize(value string) (int64, error) {
	value = strings.TrimSpace(strings.ToUpper(value))
	units := []struct {
		suffix string
		factor int64
	}{
		{"TB", 1 << 40}, {"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10},
		{"T", 1 << 40}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}, {"B", 1},
	}
	for _, unit := range units {
		if strings.HasSuffix(value, unit.suffix) {
			number := strings.TrimSpace(strings.TrimSuffix(value, unit.suffix))
			parsed, err := strconv.ParseInt(number, 10, 64)
			if err != nil || parsed < 1 || parsed > int64(^uint64(0)>>1)/unit.factor {
				return 0, fmt.Errorf("invalid size %q", value)
			}
			return parsed * unit.factor, nil
		}
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed < 1 {
		return 0, fmt.Errorf("invalid size %q", value)
	}
	return parsed, nil
}

func validateMapURL(value string, tileTemplate bool) error {
	if tileTemplate {
		value = strings.NewReplacer("{z}", "0", "{x}", "0", "{y}", "0").Replace(value)
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.User != nil || parsed.Fragment != "" {
		return fmt.Errorf("map URL must be an absolute HTTP(S) URL without credentials or a fragment")
	}
	return nil
}

// APIBasePath returns the API base path (e.g., "/api/v1").
// AI.md PART 14: never hardcode v1 — always use this method.
func (c *ServerConfig) APIBasePath() string {
	return "/api/" + c.APIVersion
}

// windowsProgramData returns %ProgramData% (system-wide writable data), falling
// back to the documented default if the environment variable is unset.
func windowsProgramData() string {
	if v := os.Getenv("ProgramData"); v != "" {
		return v
	}
	return `C:\ProgramData`
}

// windowsLocalAppData returns %LocalAppData% (per-user local data), falling
// back to a best-effort path under the user's home directory if unset.
func windowsLocalAppData() string {
	if v := os.Getenv("LocalAppData"); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return filepath.Join(home, "AppData", "Local")
}

// GetDatabaseDir returns the SQLite database directory
// Priority: Explicit config -> DATABASE_DIR env -> Container default -> Native default
func (c *ServerConfig) GetDatabaseDir() string {
	// 1. Explicit configuration
	if c.Database.Dir != "" {
		return c.Database.Dir
	}

	// 2. DATABASE_DIR environment variable
	if envDir := os.Getenv("DATABASE_DIR"); envDir != "" {
		return envDir
	}

	// 3. Container default: /data/db/sqlite
	if isContainer() {
		return "/data/db/sqlite"
	}

	// 4. Native default derived from DataDir when explicitly set
	if c.DataDir != "" {
		return filepath.Join(c.DataDir, "db")
	}

	// 5. Root/user native, branched by OS (AI.md PART 4)
	switch runtime.GOOS {
	case "windows":
		if os.Getuid() == 0 {
			return filepath.Join(windowsProgramData(), constants.InternalOrg, constants.InternalName, "data", "db")
		}
		return filepath.Join(windowsLocalAppData(), constants.InternalOrg, constants.InternalName, "db")
	case "darwin":
		if os.Getuid() == 0 {
			return filepath.Join("/Library", "Application Support", constants.InternalOrg, constants.InternalName, "db")
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "./db"
		}
		return filepath.Join(home, "Library", "Application Support", constants.InternalOrg, constants.InternalName, "db")
	case "freebsd", "openbsd", "netbsd":
		if os.Getuid() == 0 {
			return filepath.Join("/var", "db", constants.InternalOrg, constants.InternalName, "db")
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "./db"
		}
		return filepath.Join(home, ".local", "share", constants.InternalOrg, constants.InternalName, "db")
	default:
		if os.Getuid() == 0 {
			return "/var/lib/" + constants.InternalOrg + "/" + constants.InternalName + "/db"
		}

		home, err := os.UserHomeDir()
		if err != nil {
			return "./db"
		}
		return filepath.Join(home, ".local", "share", constants.InternalOrg, constants.InternalName, "db")
	}
}

// GetBackupDir returns the backup directory per AI.md PART 4.
// Priority: Explicit config → Container default → Root native → User native
func (c *ServerConfig) GetBackupDir() string {
	// 1. Explicit configuration (server.yml backup_dir or --backup CLI flag)
	if c.Backup.Dir != "" {
		return c.Backup.Dir
	}

	// 2. Container default: /data/backups/caswhois (AI.md PART 4)
	if isContainer() {
		return "/data/backups/caswhois"
	}

	// 3. Root/user native, branched by OS (AI.md PART 4)
	switch runtime.GOOS {
	case "windows":
		if os.Getuid() == 0 {
			return filepath.Join(windowsProgramData(), "Backups", constants.InternalOrg, constants.InternalName)
		}
		return filepath.Join(windowsLocalAppData(), "Backups", constants.InternalOrg, constants.InternalName)
	case "darwin":
		if os.Getuid() == 0 {
			return filepath.Join("/Library", "Backups", constants.InternalOrg, constants.InternalName)
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "./backups"
		}
		return filepath.Join(home, "Library", "Backups", constants.InternalOrg, constants.InternalName)
	case "freebsd", "openbsd", "netbsd":
		if os.Getuid() == 0 {
			return filepath.Join("/var", "backups", constants.InternalOrg, constants.InternalName)
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "./backups"
		}
		return filepath.Join(home, ".local", "share", "Backups", constants.InternalOrg, constants.InternalName)
	default:
		if os.Getuid() == 0 {
			return "/mnt/Backups/" + constants.InternalOrg + "/" + constants.InternalName
		}

		home, err := os.UserHomeDir()
		if err != nil {
			return "./backups"
		}
		return filepath.Join(home, ".local", "share", "Backups", constants.InternalOrg, constants.InternalName)
	}
}

// GetLogDir returns the log directory per AI.md PART 4.
// Priority: Explicit config → Container default → Root native → User native
func (c *ServerConfig) GetLogDir() string {
	// 1. Explicit configuration (server.yml log_dir or --log CLI flag)
	if c.LogDir != "" {
		return c.LogDir
	}

	// 2. Container default: /data/log/caswhois (AI.md PART 4)
	if isContainer() {
		return "/data/log/caswhois"
	}

	// 3. Root/user native, branched by OS (AI.md PART 4)
	switch runtime.GOOS {
	case "windows":
		if os.Getuid() == 0 {
			return filepath.Join(windowsProgramData(), constants.InternalOrg, constants.InternalName, "logs")
		}
		return filepath.Join(windowsLocalAppData(), constants.InternalOrg, constants.InternalName, "logs")
	case "darwin":
		if os.Getuid() == 0 {
			return filepath.Join("/Library", "Logs", constants.InternalOrg, constants.InternalName)
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "./logs"
		}
		return filepath.Join(home, "Library", "Logs", constants.InternalOrg, constants.InternalName)
	case "freebsd", "openbsd", "netbsd":
		if os.Getuid() == 0 {
			return filepath.Join("/var", "log", constants.InternalOrg, constants.InternalName)
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "./logs"
		}
		return filepath.Join(home, ".local", "log", constants.InternalOrg, constants.InternalName)
	default:
		if os.Getuid() == 0 {
			return "/var/log/" + constants.InternalOrg + "/" + constants.InternalName
		}

		home, err := os.UserHomeDir()
		if err != nil {
			return "./logs"
		}
		return filepath.Join(home, ".local", "log", constants.InternalOrg, constants.InternalName)
	}
}

// GetDatabaseConfig returns the saved database configuration and its local path.
func (c *ServerConfig) GetDatabaseConfig() (driver, url, path string) {
	if c.Database.InvalidReason != "" {
		return "invalid", "", ""
	}
	if c.Database.URL != "" {
		return databaseConnection(c.Database.Driver, c.Database.URL, c.GetDatabaseDir())
	}
	driver = normalizeDatabaseDriver(c.Database.Driver)
	if driver == "" {
		driver = "sqlite"
	}
	if c.Database.Host != "" {
		if driver == "sqlite" && (strings.HasPrefix(strings.ToLower(c.Database.Host), "file:") || filepath.IsAbs(c.Database.Host) || isWindowsDatabasePath(c.Database.Host)) {
			return "sqlite", c.Database.Host, filepath.Dir(filepath.Clean(strings.TrimPrefix(c.Database.Host, "file://")))
		}
		if driver == "sqlite" || driver == "invalid" {
			logDatabaseConfigWarning("db-type-required", "ERROR: db.host requires db.driver; set db.driver to the database type")
			return "invalid", "", ""
		}
	}
	if driver == "invalid" {
		logDatabaseConfigWarning("invalid-driver", "ERROR: db.driver is unsupported")
		return "invalid", "", ""
	}
	if driver == "sqlite" {
		return driver, "", c.GetDatabaseDir()
	}
	connectionURL := databaseURLFromFields(c.Database, driver)
	if connectionURL == "" {
		logDatabaseConfigWarning("db-connection-fields", "ERROR: database connection fields are incomplete; set db.host and db.name")
		return "invalid", "", ""
	}
	return driver, connectionURL, ""
}

func databaseURLFromFields(cfg DatabaseConfig, driver string) string {
	host := strings.TrimSpace(cfg.Host)
	if driver == "libsql" {
		if host == "" {
			return ""
		}
		if strings.Contains(host, "://") {
			return host
		}
		return "libsql://" + host
	}
	if host == "" {
		host = "localhost"
	}
	if strings.TrimSpace(cfg.Name) == "" {
		return ""
	}
	if strings.HasPrefix(host, "unix://") {
		if driver == "postgres" {
			connection := &url.URL{Scheme: "postgresql", Path: "/" + cfg.Name}
			if cfg.Username != "" {
				connection.User = url.UserPassword(cfg.Username, cfg.Password)
			}
			query := connection.Query()
			query.Set("host", strings.TrimPrefix(host, "unix://"))
			if cfg.SSLMode != "" {
				query.Set("sslmode", cfg.SSLMode)
			}
			connection.RawQuery = query.Encode()
			return connection.String()
		}
		if driver == "mysql" {
			connection := &url.URL{Scheme: "mysql", Host: "localhost", Path: "/" + cfg.Name}
			if cfg.Username != "" {
				connection.User = url.UserPassword(cfg.Username, cfg.Password)
			}
			query := connection.Query()
			query.Set("unix_socket", strings.TrimPrefix(host, "unix://"))
			if cfg.SSLMode == "disable" {
				query.Set("tls", "false")
			} else if cfg.SSLMode == "prefer" {
				query.Set("tls", "preferred")
			} else if cfg.SSLMode != "" {
				query.Set("tls", "true")
			}
			connection.RawQuery = query.Encode()
			return connection.String()
		}
		return ""
	}
	port := strings.TrimSpace(cfg.Port)
	if port != "" {
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			host = "[" + host + "]"
		}
		host = net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	connection := &url.URL{Host: host}
	if cfg.Username != "" {
		connection.User = url.UserPassword(cfg.Username, cfg.Password)
	}
	switch driver {
	case "postgres":
		connection.Scheme = "postgresql"
		connection.Path = "/" + cfg.Name
	case "mysql":
		connection.Scheme = "mysql"
		connection.Path = "/" + cfg.Name
		if cfg.SSLMode != "" {
			query := connection.Query()
			switch cfg.SSLMode {
			case "disable":
				query.Set("tls", "false")
			case "prefer":
				query.Set("tls", "preferred")
			default:
				query.Set("tls", "true")
			}
			connection.RawQuery = query.Encode()
		}
	case "mssql":
		connection.Scheme = "sqlserver"
		query := connection.Query()
		query.Set("database", cfg.Name)
		if cfg.SSLMode != "" {
			query.Set("encrypt", strconv.FormatBool(cfg.SSLMode != "disable"))
		}
		connection.RawQuery = query.Encode()
	default:
		return ""
	}
	if driver == "postgres" && cfg.SSLMode != "" {
		query := connection.Query()
		query.Set("sslmode", cfg.SSLMode)
		connection.RawQuery = query.Encode()
	}
	return connection.String()
}

func isWindowsDatabasePath(value string) bool {
	return len(value) >= 3 && ((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z')) && value[1] == ':' && (value[2] == '\\' || value[2] == '/')
}

func databaseConnection(configuredDriver, connectionURL, defaultDir string) (string, string, string) {
	configuredDriver = normalizeDatabaseDriver(configuredDriver)
	connectionURL = strings.TrimSpace(connectionURL)
	if isWindowsDatabasePath(connectionURL) {
		return "sqlite", connectionURL, filepath.Dir(filepath.Clean(connectionURL))
	}
	if nativeDriver := nativeDatabaseDriver(connectionURL); nativeDriver != "" {
		if nativeDriver == "invalid" {
			logDatabaseConfigWarning("invalid-native-connection", "ERROR: db.url is invalid; use the URL form or the driver's native form")
			return "invalid", connectionURL, ""
		}
		if configuredDriver != "" && configuredDriver != nativeDriver {
			logDatabaseConfigWarning("driver-mismatch", "WARN: database connection string selects a different driver; the connection string wins")
		}
		return nativeDriver, connectionURL, ""
	}
	scheme, _, hasScheme := strings.Cut(connectionURL, ":")
	if hasScheme {
		scheme = strings.ToLower(scheme)
		selected := ""
		switch scheme {
		case "libsql", "https", "http":
			selected = "libsql"
		case "postgres", "postgresql":
			selected = "postgres"
		case "mysql", "mariadb":
			selected = "mysql"
		case "sqlserver", "mssql":
			selected = "mssql"
		case "file", "sqlite", "sqlite2", "sqlite3":
			parsed, err := url.Parse(connectionURL)
			if err != nil {
				logDatabaseConfigWarning("invalid-url", "ERROR: db.url is invalid; use the URL form or the driver's native form")
				return "invalid", connectionURL, ""
			}
			if parsed.RawQuery != "" || parsed.Fragment != "" {
				logDatabaseConfigWarning("sqlite-url-options", "ERROR: SQLite URL query options are not accepted; use db.dir and the database helper settings")
				return "invalid", connectionURL, ""
			}
			if configuredDriver != "" && configuredDriver != "sqlite" {
				logDatabaseConfigWarning("driver-mismatch", "WARN: database URL scheme selects a different driver; the connection string wins")
			}
			filePath := parsed.Path
			if filePath == "" {
				filePath = strings.TrimPrefix(connectionURL, parsed.Scheme+":")
			}
			return "sqlite", connectionURL, filepath.Dir(filepath.Clean(filePath))
		default:
			logDatabaseConfigWarning("invalid-url", "ERROR: db.url uses an unsupported scheme; use the URL form or the driver's native form")
			return "invalid", connectionURL, ""
		}
		if configuredDriver != "" && configuredDriver != selected {
			logDatabaseConfigWarning("driver-mismatch", "WARN: database URL scheme selects a different driver; the connection string wins")
		}
		return selected, connectionURL, ""
	}
	if configuredDriver != "" && configuredDriver != "sqlite" {
		logDatabaseConfigWarning("invalid-native-connection", "ERROR: db.url is invalid; use the URL form or the driver's native form")
		return "invalid", connectionURL, ""
	}
	if strings.HasPrefix(strings.ToLower(connectionURL), "jdbc:") {
		logDatabaseConfigWarning("invalid-url", "ERROR: db.url uses an unsupported scheme; use the URL form or the driver's native form")
		return "invalid", connectionURL, ""
	}
	if filepath.IsAbs(connectionURL) || isWindowsDatabasePath(connectionURL) {
		return "sqlite", connectionURL, filepath.Dir(filepath.Clean(connectionURL))
	}
	return "sqlite", connectionURL, defaultDir
}

func normalizeDatabaseDriver(driver string) string {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "":
		return ""
	case "sqlite", "sqlite2", "sqlite3":
		return "sqlite"
	case "libsql", "turso":
		return "libsql"
	case "postgres", "pgsql", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql":
		return "mssql"
	default:
		return "invalid"
	}
}

func nativeDatabaseDriver(value string) string {
	trimmed := strings.TrimSpace(value)
	if strings.Contains(trimmed, "://") {
		return ""
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "host=") || strings.Contains(lower, "dbname=") {
		return "postgres"
	}
	if !strings.Contains(trimmed, "=") || !strings.Contains(trimmed, ";") {
		return ""
	}
	for _, field := range strings.Split(trimmed, ";") {
		key, _, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "server", "data source", "datasource":
			return "mssql"
		}
	}
	return "invalid"
}

// IsContainer detects if running in a container (Docker, LXC, Kubernetes).
func IsContainer() bool {
	// Check for Docker
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}

	// Check for container in cgroup
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		content := string(data)
		if len(content) > 0 && (contains(content, "docker") || contains(content, "lxc") || contains(content, "kubepods")) {
			return true
		}
	}

	return false
}

// isContainer is the unexported alias used internally.
func isContainer() bool { return IsContainer() }

// contains checks if string contains substring
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > len(substr) && hasSubstring(s, substr))
}

func hasSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// boolPtr returns a pointer to the given bool, for optional TaskConfig fields.
func boolPtr(b bool) *bool {
	return &b
}

// Save writes the configuration to server.yml
// IsDebug returns true when debug mode is active (--debug flag or DEBUG env var).
func (c *ServerConfig) IsDebug() bool {
	return c.Debug
}

// IsProduction returns true when the server is running in production mode.
func (c *ServerConfig) IsProduction() bool {
	return c.Mode == "" || c.Mode == "production" || c.Mode == "prod"
}

// IsDevelopment returns true when the server is running in development mode.
func (c *ServerConfig) IsDevelopment() bool {
	return c.Mode == "development" || c.Mode == "dev" || c.Mode == "debug"
}

// Sanitized returns a copy of the config with sensitive values redacted.
func (c *ServerConfig) Sanitized() map[string]any {
	return map[string]any{
		"address":          c.Address,
		"port":             c.Port,
		"mode":             c.Mode,
		"debug":            c.Debug,
		"data_dir":         c.DataDir,
		"log_dir":          c.LogDir,
		"backup_dir":       c.Backup.Dir,
		"smtp_host":        c.Notifications.Email.SMTP.Host,
		"smtp_tls_mode":    c.Notifications.Email.SMTP.TLS,
		"metrics_enabled":  c.Metrics.Enabled,
		"metrics_endpoint": c.Metrics.Endpoint,
		"server_token":     "xxxxx",
	}
}

func secureConfigDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(path, 0700); err != nil {
		return fmt.Errorf("secure config directory: %w", err)
	}
	return nil
}

func readOperatorToken(path string) (string, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read secrets file: %w", err)
	}
	var secrets struct {
		Server struct {
			Token string `yaml:"token"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &secrets); err != nil {
		return "", fmt.Errorf("parse secrets file: %w", err)
	}
	return secrets.Server.Token, nil
}

func readMetricsTokens(path string) (MetricsTokens, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return MetricsTokens{}, nil
	}
	if err != nil {
		return MetricsTokens{}, fmt.Errorf("read secrets file: %w", err)
	}
	var secrets map[string]any
	if err := yaml.Unmarshal(data, &secrets); err != nil {
		return MetricsTokens{}, fmt.Errorf("parse secrets file: %w", err)
	}
	return MetricsTokens{
		Prometheus: firstNonempty(nestedString(secrets, "metrics", "prometheus", "token"), nestedString(secrets, "metrics", "auth", "tokens", "prometheus"), nestedString(secrets, "server", "metrics", "auth", "tokens", "prometheus")),
		Grafana:    firstNonempty(nestedString(secrets, "metrics", "grafana", "token"), nestedString(secrets, "metrics", "auth", "tokens", "grafana"), nestedString(secrets, "server", "metrics", "auth", "tokens", "grafana")),
		Loki:       firstNonempty(nestedString(secrets, "metrics", "loki", "token", "pull"), nestedString(secrets, "metrics", "auth", "tokens", "loki"), nestedString(secrets, "server", "metrics", "auth", "tokens", "loki")),
	}, nil
}

// ReadOperatorToken reads the existing operator token without creating or
// migrating configuration files. Sensitive CLI actions use it for local
// authorization before contacting the server.
func ReadOperatorToken(configDir string) (string, error) {
	return readOperatorToken(filepath.Join(configDir, "secrets.yml"))
}
