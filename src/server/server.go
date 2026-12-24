package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/whois/src/blocklist"
	"github.com/apimgr/whois/src/cache"
	"github.com/apimgr/whois/src/common/constants"
	"github.com/apimgr/whois/src/common/i18n"
	"github.com/apimgr/whois/src/config"
	"github.com/apimgr/whois/src/cve"
	"github.com/apimgr/whois/src/db"
	"github.com/apimgr/whois/src/email"
	"github.com/apimgr/whois/src/geoip"
	"github.com/apimgr/whois/src/graphql"
	"github.com/apimgr/whois/src/health"
	"github.com/apimgr/whois/src/i2p"
	caslogger "github.com/apimgr/whois/src/logger"
	"github.com/apimgr/whois/src/metrics"
	"github.com/apimgr/whois/src/ratelimit"
	runtimeinfo "github.com/apimgr/whois/src/runtime"
	"github.com/apimgr/whois/src/scheduler"
	appsignal "github.com/apimgr/whois/src/signal"
	casssl "github.com/apimgr/whois/src/ssl"
	"github.com/apimgr/whois/src/svcmgr"
	"github.com/apimgr/whois/src/swagger"
	castor "github.com/apimgr/whois/src/tor"
	"github.com/apimgr/whois/src/update"
	"github.com/apimgr/whois/src/whois"
	"github.com/apimgr/whois/src/whois/records"
	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Server represents the HTTP server
type torRuntime interface {
	OnionAddress() string
	OutboundEnabled() bool
	GetHTTPClient(bool) *http.Client
	Health(context.Context) error
	Serve(http.Handler, time.Duration, time.Duration, time.Duration) error
	Close() error
}

type Server struct {
	config             *config.ServerConfig
	urlLearning        *urlLearningState
	cveUpdater         *cve.Updater
	startupBanner      func() (string, string)
	pidFileOverride    string
	server             *http.Server
	httpsServer        *http.Server
	apiRouter          chi.Router
	routeRegistry      *swagger.Registry
	openAPISpec        *swagger.OpenAPISpec
	info               *runtimeinfo.RuntimeInfo
	cache              cache.Cache
	ratelimit          *ratelimit.Limiter
	writeLimiter       *ratelimit.Limiter
	healthLimiter      *ratelimit.Limiter
	globalBurstLimiter *ratelimit.Limiter
	strictLimiter      *ratelimit.Limiter
	authFailureLimiter *ratelimit.Limiter
	database           *db.DB
	scheduler          *scheduler.Scheduler
	geoip              *geoip.GeoIPManager
	blocklists         *blocklist.Manager
	email              *email.EmailManager
	metrics            *metrics.Collector
	torService         torRuntime
	torMu              sync.RWMutex
	torStatus          string
	torActions         chan torActionRequest
	torMaintenance     *castor.Maintenance
	i2pService         *i2p.Service
	i2pMu              sync.RWMutex
	i2pUpdateMu        sync.Mutex
	i2pStatus          string
	i2pProvider        i2p.Provider
	i2pListener        net.Listener
	i2pServer          *http.Server
	// logger manages the four required log files (PART 11).
	logger *caslogger.Logger
	// startTime is the server start time, used for uptime calculation.
	startTime           time.Time
	cliBinaryCacheMu    sync.RWMutex
	cliBinaryCacheDir   string
	cliBinaryCacheStamp string
	cliBinaryCache      map[string]CLIBinaryInfo
	// stats holds atomic runtime counters surfaced via /server/stats.
	stats       serverStats
	hotCounters hotCounterBuffer
	// lookupService handles RDAP-first lookups with WHOIS fallback
	lookupService       *whois.LookupService
	serverTokenHashOnce sync.Once
	serverTokenHash     [32]byte
	rateLimitHMACKey    []byte
	// configManager polls server.yml for external edits and applies
	// hot-reloadable settings in place, flagging restart-required ones
	// (AI.md PART 8 — Smart Config Reload).
	configManager          *config.ConfigManager
	shuttingDown           atomic.Bool
	startedElevated        bool
	updateRestartCh        chan struct{}
	updateRestartRequested atomic.Bool
	candidateReadyCallback func() error
}

type torRequestContextKey struct{}

func torRequestHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity := torCircuitIdentity(r.RemoteAddr)
		r = r.WithContext(context.WithValue(r.Context(), torRequestContextKey{}, identity))
		r.RemoteAddr = identity
		next.ServeHTTP(w, r)
	})
}

func torRequestIdentity(r *http.Request) (string, bool) {
	identity, ok := r.Context().Value(torRequestContextKey{}).(string)
	return identity, ok
}

func torCircuitIdentity(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]")).To16()
	if ip == nil {
		return "tor"
	}
	return "tor:" + strconv.FormatUint(uint64(binary.BigEndian.Uint32(ip[12:16])), 10)
}

func ipv6Unavailable(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "address family not supported") ||
		strings.Contains(message, "family not supported by protocol") ||
		strings.Contains(message, "protocol not supported")
}

// New creates a new Server instance.
// lgr may be nil; logging is silently disabled in that case.
func New(cfg *config.ServerConfig, database *db.DB, lgr *caslogger.Logger) *Server {
	if strings.TrimSpace(cfg.Web.UI.Accent) != "" && !accentStylesheetURL(cfg.Web.UI.Accent) {
		log.Printf("WARN: invalid web.ui.accent; using the built-in theme palette")
	}
	memCache, err := cache.New(context.Background(), cache.Config{
		Type:          cfg.Cache.Type,
		URL:           cfg.Cache.URL,
		Host:          cfg.Cache.Host,
		Port:          cfg.Cache.Port,
		Username:      cfg.Cache.Username,
		Password:      cfg.Cache.Password,
		DB:            cfg.Cache.DB,
		TLS:           cfg.Cache.TLS,
		TLSSkipVerify: cfg.Cache.TLSSkipVerify,
		PoolSize:      cfg.Cache.PoolSize,
		MinIdle:       cfg.Cache.MinIdle,
		Timeout:       cfg.Cache.Timeout,
		Prefix:        cfg.Cache.Prefix,
	})
	if err != nil {
		log.Printf("WARN: Failed to initialize %q cache backend, falling back to in-process memory: %v", cfg.Cache.Type, err)
		memCache = cache.NewMemoryCache(100*1024*1024, 5*time.Minute)
	}
	readLimit := cfg.RateLimit.Read
	if readLimit.Requests <= 0 || readLimit.Window <= 0 {
		readLimit = config.RateLimitEndpointConfig{Requests: 120, Window: 60}
	}
	writeLimit := cfg.RateLimit.Write
	if writeLimit.Requests <= 0 || writeLimit.Window <= 0 {
		writeLimit = config.RateLimitEndpointConfig{Requests: 10, Window: 60}
	}
	healthLimit := cfg.RateLimit.Health
	if healthLimit.Requests <= 0 || healthLimit.Window <= 0 {
		healthLimit = config.RateLimitEndpointConfig{Requests: 120, Window: 60}
	}
	globalBurst := cfg.RateLimit.GlobalBurst
	if globalBurst <= 0 {
		globalBurst = 240
	}
	cfg.RateLimit.Read = readLimit
	cfg.RateLimit.Write = writeLimit
	cfg.RateLimit.Health = healthLimit
	cfg.RateLimit.GlobalBurst = globalBurst
	rateLimiter := ratelimit.New(readLimit.Requests, time.Duration(readLimit.Window)*time.Second)
	writeLimiter := ratelimit.New(writeLimit.Requests, time.Duration(writeLimit.Window)*time.Second)
	healthLimiter := ratelimit.New(healthLimit.Requests, time.Duration(healthLimit.Window)*time.Second)
	globalBurstLimiter := ratelimit.New(globalBurst, time.Minute)
	strictLimit := cfg.RateLimit.Strict
	if strictLimit.Requests <= 0 || strictLimit.Window <= 0 {
		strictLimit = config.RateLimitEndpointConfig{Requests: 10, Window: 900}
	}
	authFailureLimit := cfg.RateLimit.AuthFailures
	if authFailureLimit.Requests <= 0 || authFailureLimit.Window <= 0 {
		authFailureLimit = config.RateLimitEndpointConfig{Requests: 5, Window: 900}
	}
	cfg.RateLimit.Strict = strictLimit
	cfg.RateLimit.AuthFailures = authFailureLimit
	strictLimiter := ratelimit.New(strictLimit.Requests, time.Duration(strictLimit.Window)*time.Second)
	authFailureLimiter := ratelimit.New(authFailureLimit.Requests, time.Duration(authFailureLimit.Window)*time.Second)

	// Initialize scheduler with configurable timezone and catch-up window (AI.md PART 18).
	schedTimezone := cfg.Scheduler.Timezone
	if schedTimezone == "" {
		schedTimezone = "America/New_York"
	}
	schedCatchUp := 1 * time.Hour
	if cfg.Scheduler.CatchUpWindow != "" {
		if d, parseErr := time.ParseDuration(cfg.Scheduler.CatchUpWindow); parseErr == nil {
			schedCatchUp = d
		}
	}
	sched, err := scheduler.NewWithStore(database, schedTimezone, schedCatchUp)
	if err != nil {
		log.Printf("WARN: Failed to initialize scheduler: %v", err)
		sched = nil
	}
	if sched != nil {
		sched.SetSecurityCleanup(cfg.Security.Reports.RetentionDays, filepath.Join(cfg.ConfigDir, "security", "pgp.priv.old.asc.enc"))
	}

	// Initialize GeoIP (AI.md PART 19 — server.geoip.*).
	// Security DBs live under data_dir, not config_dir (AI.md PART 4).
	var geoipMgr *geoip.GeoIPManager
	if cfg.GeoIP.Dir == "" {
		cfg.GeoIP.Dir = filepath.Join(cfg.DataDir, "security", "geoip")
	}
	geoipCfg := geoip.GeoIPConfig{
		Enabled:   cfg.GeoIP.Enabled,
		Dir:       cfg.GeoIP.Dir,
		UserAgent: constants.InternalName + "/" + Version,
		Databases: geoip.DatabaseConfig{
			ASN:     cfg.GeoIP.Databases.ASN,
			Country: cfg.GeoIP.Databases.Country,
			City:    cfg.GeoIP.Databases.City,
			WHOIS:   cfg.GeoIP.Databases.WHOIS,
		},
	}
	geoipMgr, err = geoip.NewGeoIPManager(geoipCfg)
	if err != nil {
		log.Printf("WARN: Failed to initialize GeoIP: %v", err)
		geoipMgr = nil
	}
	var blocklistMgr *blocklist.Manager
	if cfg.Security.Blocklists.Enabled {
		extraSources := make([]blocklist.Source, 0, len(cfg.Security.Blocklists.ExtraSources))
		for _, source := range cfg.Security.Blocklists.ExtraSources {
			enabled := true
			if source.Enabled != nil {
				enabled = *source.Enabled
			}
			extraSources = append(extraSources, blocklist.Source{ID: source.ID, Type: source.Type, URL: source.URL, Format: source.Format, Enabled: enabled})
		}
		blocklistMgr, err = blocklist.New(filepath.Join(cfg.DataDir, "security", "blocklists"), extraSources, cfg.TrustedProxies.Additional)
		if err != nil {
			log.Printf("WARN: Failed to initialize blocklists: %v", err)
			blocklistMgr = nil
		} else {
			blocklistMgr.SetAutoUpdate(cfg.Security.Blocklists.AutoUpdate)
		}
	}
	if blocklistMgr != nil {
		for _, sourceID := range blocklistMgr.IDs() {
			id := sourceID
			health.Register("blocklist_"+id, false, func() string {
				return blocklistMgr.HealthStatus(id, time.Now().UTC())
			})
		}
	}
	if cfg.GeoIP.Enabled {
		for _, database := range []struct {
			name    string
			enabled bool
		}{
			{name: "asn", enabled: cfg.GeoIP.Databases.ASN},
			{name: "country", enabled: cfg.GeoIP.Databases.Country},
			{name: "city_ipv4", enabled: cfg.GeoIP.Databases.City},
			{name: "city_ipv6", enabled: cfg.GeoIP.Databases.City},
		} {
			if !database.enabled {
				continue
			}
			name := database.name
			health.Register("geoip_"+name, false, func() string {
				if geoipMgr == nil {
					return "error"
				}
				return geoipMgr.DatasetStatus(name)
			})
		}
	}

	// Initialize Metrics (PART 20)
	metricsCfg := metrics.MetricsConfig{
		Enabled:         cfg.Metrics.Enabled,
		Endpoint:        cfg.Metrics.Endpoint,
		IncludeSystem:   cfg.Metrics.IncludeSystem,
		IncludeRuntime:  cfg.Metrics.IncludeRuntime,
		DurationBuckets: cfg.Metrics.DurationBuckets,
		SizeBuckets:     cfg.Metrics.SizeBuckets,
	}
	metricsCollector := metrics.New(constants.InternalName, metricsCfg)
	if database != nil {
		database.SetWriteMetrics(metricsCollector)
	}
	if metricsCollector != nil {
		// Set application info from build variables (will be set by main.go)
		metricsCollector.SetAppInfo("0.1.0", "dev", "unknown", "go1.21")
		log.Println("[Metrics] Initialized")
	}

	// Initialize Email manager (AI.md PART 17 — server.notifications.email.smtp.*).
	emailMgr := email.NewEmailManager(cfg.ConfigDir)
	smtp := cfg.Notifications.Email.SMTP
	from := cfg.Notifications.Email.From
	if smtp.Host != "" {
		// Explicit SMTP configured — apply settings and test connection.
		emailMgr.Configure(
			smtp.Host,
			smtp.Port,
			smtp.Username,
			smtp.Password,
			smtp.TLS,
			from.Name,
			from.Email,
		)
		if err := emailMgr.TestConnection(); err != nil {
			log.Printf("[Email] SMTP connection test failed: %v — email features disabled", err)
			emailMgr.Disable()
		} else {
			emailMgr.Enable()
			log.Printf("[Email] SMTP configured and reachable at %s:%d", smtp.Host, smtp.Port)
		}
	} else {
		// No explicit SMTP — attempt auto-detection in background
		go func() {
			info := runtimeinfo.Detect()
			detected := emailMgr.AutoDetectSMTP(info.FQDN, info.PrimaryIPv4)
			if detected {
				log.Printf("[Email] SMTP auto-detected at %s — email features enabled", emailMgr.GetSMTPInfo()["host"])
				emailMgr.Enable()
			} else {
				log.Printf("[Email] No local SMTP found — email features disabled")
			}
		}()
	}

	// Initialize WHOIS/RDAP lookup service (AI.md IDEA.md — RDAP support).
	lookupSvc := whois.NewLookupService(cfg.DataDir, memCache)
	if err := lookupSvc.LoadBootstrap(); err != nil {
		log.Printf("INFO: RDAP bootstrap not available: %v — will use WHOIS only until bootstrap is fetched", err)
	} else if lookupSvc.HasRDAPData() {
		log.Println("[WHOIS] RDAP bootstrap loaded — using RDAP-first strategy")
	}
	var rateLimitHMACKey []byte
	if database != nil {
		rateLimitHMACKey, err = database.AppSecret(context.Background(), "installation_secret")
		if err != nil {
			log.Printf("WARN: cannot load installation_secret for persistent rate-limit keys: %v", err)
		}
	}
	if len(rateLimitHMACKey) == 0 {
		rateLimitHMACKey = make([]byte, 32)
		if _, err := rand.Read(rateLimitHMACKey); err != nil {
			log.Printf("ERROR: cannot initialize rate-limit key: %v", err)
			rateLimitHMACKey = nil
		}
	}

	srv := &Server{
		config:             cfg,
		urlLearning:        newURLLearningState(cfg.URLDetection),
		info:               runtimeinfo.Detect(),
		cache:              memCache,
		ratelimit:          rateLimiter,
		writeLimiter:       writeLimiter,
		healthLimiter:      healthLimiter,
		globalBurstLimiter: globalBurstLimiter,
		strictLimiter:      strictLimiter,
		authFailureLimiter: authFailureLimiter,
		database:           database,
		scheduler:          sched,
		geoip:              geoipMgr,
		blocklists:         blocklistMgr,
		email:              emailMgr,
		metrics:            metricsCollector,
		logger:             lgr,
		startTime:          time.Now(),
		lookupService:      lookupSvc,
		rateLimitHMACKey:   rateLimitHMACKey,
		updateRestartCh:    make(chan struct{}, 1),
	}
	srv.getServerTokenHash()
	srv.cveUpdater = cve.New(cfg.DataDir, nil, nil, nil)
	health.Register("cve_nvd", false, func() string {
		return srv.cveUpdater.Check("cve_nvd", true)
	})
	if cfg.Data.Trivy.Enabled {
		health.Register("trivy_db", false, func() string {
			return srv.cveUpdater.Check("trivy_db", true)
		})
	}
	srv.refreshCLIBinaryVersions()
	if lgr != nil {
		for _, key := range cfg.GeneratedSecrets {
			lgr.WriteAudit(caslogger.AuditEntry{Category: "config", Action: "config.secret_generated", Details: key, Success: true})
		}
		cfg.GeneratedSecrets = nil
	}

	// Register built-in tasks if scheduler initialized.
	if sched != nil {
		sched.CVEUpdateHook = func(ctx context.Context) error {
			err := srv.cveUpdater.Update(ctx, srv.config.Data.CVE, srv.config.Data.Trivy)
			health.Refresh()
			return err
		}
		// Wire real implementations for the placeholder built-in tasks
		// (AI.md PART 18) before registering them.
		sched.BackupDailyHook = func(ctx context.Context) error {
			_, err := srv.runBackup("backup-daily")
			return err
		}
		sched.BackupHourlyHook = func(ctx context.Context) error {
			_, err := srv.runBackup("backup-hourly")
			return err
		}
		sched.I2PHealthHook = func(ctx context.Context) error {
			srv.i2pMu.RLock()
			svc := srv.i2pService
			srv.i2pMu.RUnlock()
			if svc == nil {
				return nil
			}
			return svc.Health(ctx)
		}
		// Wire GeoIP update hook if GeoIP is enabled (PART 19).
		if geoipMgr != nil && geoipMgr.Enabled() {
			geoCfg := geoip.DatabaseConfig{
				ASN:     cfg.GeoIP.Databases.ASN,
				Country: cfg.GeoIP.Databases.Country,
				City:    cfg.GeoIP.Databases.City,
				WHOIS:   cfg.GeoIP.Databases.WHOIS,
			}
			sched.GeoIPUpdateHook = func(ctx context.Context) error {
				if err := geoipMgr.UpdateDatabases(ctx, geoCfg); err != nil {
					return err
				}
				health.Refresh()
				return nil
			}
		}
		if blocklistMgr != nil {
			sched.BlocklistUpdateHook = func(ctx context.Context) error {
				err := blocklistMgr.Update(ctx, false)
				if err == nil {
					if cacheErr := warmBlocklistSummary(ctx, srv.cache, blocklistMgr); cacheErr != nil {
						log.Printf("WARN: could not warm blocklist cache: %v", cacheErr)
					}
				}
				health.Refresh()
				return err
			}
		}
		// Wire Tor health hook if Tor is running (PART 31).
		if srv.torService != nil {
			sched.TorHealthHook = func(ctx context.Context) error {
				return srv.torService.Health(ctx)
			}
		}
		// Wire log-rotation hook if the logger is available (PART 11 / PART 18).
		if lgr != nil {
			sched.LogRotateHook = func(_ context.Context) error {
				return lgr.Rotate()
			}
		}
		// SSLRenewHook stays nil until the SSL manager is integrated.

		// Wire WHOIS records refresh hook — re-queries stale permanent records (PART 14).
		if srv.database != nil {
			sched.WhoisRefreshHook = func(ctx context.Context, queries []string) error {
				for _, q := range queries {
					result, qErr := whois.QueryWHOISWithCache(ctx, q, srv.cache)
					if qErr != nil {
						continue
					}
					if result.Domain == nil {
						continue
					}
					if upErr := records.UpsertRecordInStore(ctx, srv.database, q, result.Type.String(), result.Domain); upErr != nil {
						return upErr
					}
				}
				return nil
			}
		}

		// Wire RDAP bootstrap update hook (IDEA.md — RDAP support).
		sched.RDAPBootstrapHook = func(ctx context.Context) error {
			return srv.lookupService.UpdateBootstrap(ctx)
		}

		// Wire the update_check hook (AI.md PART 22). Notify-only by default;
		// only installs when update.auto_install is true, and only
		// once the release has cleared update.defer_days.
		sched.UpdateCheckHook = func(ctx context.Context) error {
			var channel update.UpdateChannel
			switch cfg.Update.Branch {
			case "beta":
				channel = update.ChannelBeta
			case "devel":
				channel = update.ChannelDevel
			default:
				channel = update.ChannelStable
			}

			info, err := update.CheckForUpdatesScheduled(Version, channel, cfg.Update.DeferDays)
			if err != nil {
				return err
			}
			var previousVersion string
			_ = srv.database.Read().QueryRowContext(ctx, "SELECT latest_version FROM update_check_state WHERE id='server'").Scan(&previousVersion)
			firstSeen := info.Available && info.LatestVersion != previousVersion
			if err := update.PersistCheck(ctx, srv.database, channel, info); err != nil {
				return fmt.Errorf("persist update check result: %w", err)
			}
			if !info.Available {
				return nil
			}
			manualCommand := constants.InternalName + " --update yes"
			manualInstruction := ""
			if runtime.GOOS == "windows" && svcmgr.IsRunningAsService() {
				manualInstruction = "Run this command from an elevated prompt."
			} else if runtime.GOOS != "windows" {
				if executable, pathErr := update.CurrentBinaryPath(); pathErr == nil && !update.CanManageInstall(executable) {
					manualCommand = "sudo " + manualCommand
				}
			}

			if firstSeen {
				log.Printf("WARN: update available: %s -> %s", info.CurrentVersion, info.LatestVersion)
				if cfg.Notifications.Email.SMTP.Host != "" && cfg.Notifications.Email.Events.UpdateAvailable && srv.email != nil && srv.email.IsEnabled() && cfg.Contact.Admin.Email != "" {
					_ = srv.email.SendEmail(cfg.Contact.Admin.Email, "update_available", email.EmailData{
						"app_name": cfg.Branding.Title, "fqdn": cfg.FQDN,
						"current_version": info.CurrentVersion, "latest_version": info.LatestVersion,
						"command": manualCommand, "instruction": manualInstruction,
						"timestamp": i18n.FormatTimeInZone(time.Now(), "en", i18n.ServerTimeZone()),
					})
				}
			}
			if !cfg.Update.AutoInstall {
				return nil
			}
			if !srv.startedElevated {
				if firstSeen {
					log.Printf("WARN: automatic installation skipped because the server was not started elevated; run '%s' %s", manualCommand, manualInstruction)
					if srv.logger != nil {
						srv.logger.WriteAudit(caslogger.AuditEntry{Category: "update", Action: "update.install_skipped", TargetType: "version", TargetID: info.LatestVersion, Details: "reason=not_elevated", Success: true})
					}
				}
				return nil
			}
			if err := update.CheckFailureRecord(cfg.DataDir, info.LatestVersion); errors.Is(err, update.ErrPreviouslyFailed) {
				return nil
			} else if err != nil {
				return fmt.Errorf("read failed update state: %w", err)
			}
			binaryPath, pathErr := update.CurrentBinaryPath()
			if pathErr != nil {
				return pathErr
			}
			if _, pendingErr := os.Lstat(update.PendingRecordPath(binaryPath)); pendingErr == nil {
				return nil
			} else if !os.IsNotExist(pendingErr) {
				return fmt.Errorf("inspect pending update state: %w", pendingErr)
			}
			if err := update.StageUpdate(ctx, cfg.DataDir, info); err != nil {
				if srv.logger != nil {
					srv.logger.WriteAudit(caslogger.AuditEntry{Category: "update", Action: "update.failed", TargetType: "version", TargetID: info.LatestVersion, Details: "failure_stage=stage reason=release_staging_failed", Success: false})
				}
				if cfg.Notifications.Email.SMTP.Host != "" && cfg.Notifications.Email.Events.UpdateFailed && srv.email != nil && srv.email.IsEnabled() && cfg.Contact.Admin.Email != "" {
					_ = srv.email.SendEmail(cfg.Contact.Admin.Email, "update_failed", email.EmailData{
						"app_name": cfg.Branding.Title, "fqdn": cfg.FQDN,
						"attempted_version": info.LatestVersion, "previous_version": info.CurrentVersion,
						"failure_stage": "stage", "reason": "release_staging_failed",
						"timestamp": i18n.FormatTimeInZone(time.Now(), "en", i18n.ServerTimeZone()),
					})
				}
				return fmt.Errorf("stage update %s: %w", info.LatestVersion, err)
			}
			if srv.logger != nil {
				srv.logger.WriteAudit(caslogger.AuditEntry{Category: "update", Action: "update.staged", TargetType: "version", TargetID: info.LatestVersion, Success: true})
			}
			if runtime.GOOS != "windows" {
				switch svcmgr.DetectServiceManager() {
				case "openrc", "sysv":
					log.Printf("WARN: update %s is staged; restart the service to apply it", info.LatestVersion)
					if cfg.Notifications.Email.SMTP.Host != "" && cfg.Notifications.Email.Events.UpdateStaged && srv.email != nil && srv.email.IsEnabled() && cfg.Contact.Admin.Email != "" {
						_ = srv.email.SendEmail(cfg.Contact.Admin.Email, "update_staged", email.EmailData{
							"app_name": cfg.Branding.Title, "fqdn": cfg.FQDN,
							"latest_version": info.LatestVersion,
							"instruction":    "Restart the service to apply this update.", "command": "",
							"timestamp": i18n.FormatTimeInZone(time.Now(), "en", i18n.ServerTimeZone()),
						})
					}
					return nil
				}
			}
			srv.updateRestartRequested.Store(true)
			select {
			case srv.updateRestartCh <- struct{}{}:
			default:
			}
			return nil
		}

		if err := sched.RegisterBuiltInTasks(); err != nil {
			log.Printf("WARN: Failed to register built-in tasks: %v", err)
		}
		_ = sched.DisableTask("i2p_health")

		// Apply per-task retry overrides from server.yml (AI.md PART 18).
		if len(cfg.Scheduler.Tasks) > 0 {
			defaultRetryDelay := 5 * time.Minute
			if cfg.Scheduler.RetryDelay != "" {
				if d, parseErr := time.ParseDuration(cfg.Scheduler.RetryDelay); parseErr == nil {
					defaultRetryDelay = d
				}
			}

			overrides := make(map[string]scheduler.TaskOverride, len(cfg.Scheduler.Tasks))
			for id, tc := range cfg.Scheduler.Tasks {
				ov := scheduler.TaskOverride{RetryOnFail: tc.RetryOnFail}
				if tc.Timeout != "" {
					if d, parseErr := time.ParseDuration(tc.Timeout); parseErr == nil {
						ov.Timeout = d
					}
				}
				if tc.RetryDelay != "" {
					if d, parseErr := time.ParseDuration(tc.RetryDelay); parseErr == nil {
						ov.RetryDelay = d
					}
				}
				overrides[id] = ov
			}
			sched.ApplyTaskOverrides(overrides, cfg.Scheduler.MaxRetries, defaultRetryDelay, cfg.Scheduler.Backoff)
		}
	}

	return srv
}

func (s *Server) currentTor() torRuntime {
	s.torMu.RLock()
	defer s.torMu.RUnlock()
	return s.torService
}

// SetPIDFilePath applies the --pid/PID_FILE override before Start.
func (s *Server) SetPIDFilePath(path string) {
	s.pidFileOverride = strings.TrimSpace(path)
}

// SetCandidateReadyCallback registers the callback for a verified update candidate
// after its configured local listener passes the readiness check.
func (s *Server) SetCandidateReadyCallback(callback func() error) {
	s.candidateReadyCallback = callback
}

// SetStartupBannerCallback registers output emitted after the HTTP listeners start.
func (s *Server) SetStartupBannerCallback(callback func() (string, string)) {
	s.startupBanner = callback
}

// StartupOverlayAddresses returns overlay addresses already available at startup.
func (s *Server) StartupOverlayAddresses(wait time.Duration) (string, string) {
	deadline := time.Now().Add(wait)
	for {
		onion := ""
		if tor := s.currentTor(); tor != nil {
			onion = tor.OnionAddress()
		}
		i2pAddress := ""
		if service := s.currentI2P(); service != nil {
			i2pAddress = service.Address()
		}
		if (castor.FindBinary(s.config.Tor.Binary) == "" || onion != "") && (!s.config.I2P.Enabled || i2pAddress != "") || time.Now().After(deadline) {
			return onion, i2pAddress
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (s *Server) logStartupOverlayAddresses(ctx context.Context, onion, i2pAddress string) {
	needTor := castor.FindBinary(s.config.Tor.Binary) != "" && onion == ""
	needI2P := s.config.I2P.Enabled && i2pAddress == ""
	if !needTor && !needI2P {
		return
	}
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		torLogged, i2pLogged := !needTor, !needI2P
		for !torLogged || !i2pLogged {
			if !torLogged {
				if service := s.currentTor(); service != nil && service.OnionAddress() != "" {
					log.Printf("INFO: Tor address available: %s", service.OnionAddress())
					torLogged = true
				}
			}
			if !i2pLogged {
				if service := s.currentI2P(); service != nil && service.Address() != "" {
					log.Printf("INFO: I2P address available: %s", service.Address())
					i2pLogged = true
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// Start starts the HTTP server and waits for an operating-system shutdown signal.
func (s *Server) Start() error {
	return s.Run(context.Background(), nil)
}

// Run serves on listener until ctx is canceled or the operating system asks
// the process to shut down. A nil listener binds the configured TCP address.
func (s *Server) Run(ctx context.Context, listener net.Listener) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.startedElevated = svcmgr.IsElevated() && !svcmgr.IsRunningAsService()
	runCtx, cancelRun := context.WithCancel(ctx)
	var configManagerDone <-chan struct{}
	var extraSignalsDone <-chan struct{}
	defer func() {
		cancelRun()
		if configManagerDone != nil {
			<-configManagerDone
		}
		if extraSignalsDone != nil {
			<-extraSignalsDone
		}
	}()
	defer func() {
		if s.ratelimit != nil {
			s.ratelimit.Close()
		}
		if s.writeLimiter != nil {
			s.writeLimiter.Close()
		}
		if s.healthLimiter != nil {
			s.healthLimiter.Close()
		}
		if s.globalBurstLimiter != nil {
			s.globalBurstLimiter.Close()
		}
		if s.strictLimiter != nil {
			s.strictLimiter.Close()
		}
		if s.authFailureLimiter != nil {
			s.authFailureLimiter.Close()
		}
	}()
	writePIDFile := pidFileSupported() && !config.IsContainer() && (s.config.PIDFile || s.pidFileOverride != "")
	pidPath := ""
	if writePIDFile {
		pidPath = s.getPIDFilePath()
	}
	if err := prepareRuntimeOwnership(*s.config, pidPath); err != nil {
		return fmt.Errorf("prepare service runtime directories: %w", err)
	}
	if writePIDFile {
		// Check for an existing instance, then write the PID before dropping
		// privileges so the service-owned runtime directory stays writable.
		running, existingPID, err := CheckPIDFile(pidPath)
		if err != nil {
			return fmt.Errorf("error checking pid file: %w", err)
		}
		if running {
			return fmt.Errorf("server already running (pid %d)", existingPID)
		}
		if err := WritePIDFile(pidPath, s.config.Port); err != nil {
			return fmt.Errorf("failed to write pid file: %w", err)
		}
		defer func() { _ = RemovePIDFile(pidPath) }()
	}

	hotCounterCtx, stopHotCounters := context.WithCancel(context.Background())
	hotCounterDone := make(chan struct{})
	go func() {
		defer close(hotCounterDone)
		s.runHotCounterFlush(hotCounterCtx)
	}()
	defer func() {
		stopHotCounters()
		<-hotCounterDone
	}()

	// Setup routes and middleware
	if s.blocklists != nil {
		ctx, cancel := context.WithTimeout(runCtx, 5*time.Minute)
		updateErr := s.blocklists.Update(ctx, false)
		if updateErr != nil {
			log.Printf("WARN: Initial blocklist update failed: %v", updateErr)
		}
		if cacheErr := warmBlocklistSummary(ctx, s.cache, s.blocklists); cacheErr != nil {
			log.Printf("WARN: could not warm blocklist cache: %v", cacheErr)
		}
		cancel()
		health.Refresh()
	}
	s.torMaintenance = &castor.Maintenance{DataDir: s.config.DataDir}
	s.torActions = make(chan torActionRequest, 16)
	handler := s.setupRoutes()
	handler = s.setupMiddleware(handler)

	// Create HTTP server with configurable timeouts from server.limits (AI.md PART 12).
	bindAddress := strings.Trim(s.config.Address, "[]")
	addr := net.JoinHostPort(bindAddress, fmt.Sprint(s.config.Port))
	readTimeout := parseDurationDefault(s.config.Limits.ReadTimeout, 30*time.Second)
	writeTimeout := parseDurationDefault(s.config.Limits.WriteTimeout, 30*time.Second)
	idleTimeout := parseDurationDefault(s.config.Limits.IdleTimeout, 120*time.Second)
	s.server = &http.Server{
		Addr:         addr,
		Handler:      handler,
		ReadTimeout:  readTimeout,
		WriteTimeout: writeTimeout,
		IdleTimeout:  idleTimeout,
	}

	// Log runtime information
	log.Printf("=== Runtime Information ===")
	log.Printf("Hostname: %s", s.info.Hostname)
	log.Printf("FQDN: %s", s.info.FQDN)
	log.Printf("CPU Cores: %d", s.info.CPUCores)
	if s.info.PrimaryIPv4 != "" {
		log.Printf("Primary IPv4: %s", s.info.PrimaryIPv4)
	}
	if s.info.PrimaryIPv6 != "" {
		log.Printf("Primary IPv6: %s", s.info.PrimaryIPv6)
	}
	log.Printf("===========================")

	// Start scheduler if initialized (AI.md PART 19 - ALWAYS RUNNING)
	if s.scheduler != nil {
		if err := s.scheduler.Start(); err != nil {
			log.Printf("ERROR: Failed to start scheduler: %v", err)
		} else {
			defer func() {
				log.Printf("Stopping scheduler...")
				if err := s.scheduler.Stop(); err != nil {
					log.Printf("ERROR: Failed to stop scheduler: %v", err)
				}
			}()
			log.Printf("Scheduler started with 8 built-in tasks")
		}
	}

	// Bind the listener while still privileged so ports below 1024 can be
	// claimed, then drop to the unprivileged service account before serving
	// any request (AI.md PART 23 — bind privileged port, then drop privileges).
	var err error
	if listener == nil {
		listener, err = net.Listen("tcp", addr)
		if err != nil && bindAddress == "::" && ipv6Unavailable(err) {
			bindAddress = "0.0.0.0"
			addr = net.JoinHostPort(bindAddress, fmt.Sprint(s.config.Port))
			log.Printf("WARN: IPv6 wildcard listener is unavailable; falling back to %s", bindAddress)
			listener, err = net.Listen("tcp", addr)
			if err == nil {
				s.server.Addr = addr
			}
		}
		if err != nil {
			return fmt.Errorf("failed to bind %s: %w", addr, err)
		}
	} else {
		addr = listener.Addr().String()
		s.server.Addr = addr
		if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			bindAddress = strings.Trim(host, "[]")
		}
	}

	var httpsListener net.Listener
	dualPort := s.config.HTTPPort > 0 && s.config.HTTPSPort > 0
	if dualPort {
		s.server.Handler = s.httpRedirectHandler(handler)
	}
	// A configured HTTPS port enables TLS even when the single-port SSL switch
	// is off. TLS 1.2 is the minimum version; 1.3 is preferred.
	if s.config.TLS.Enabled || s.config.HTTPSPort > 0 {
		fqdn := s.config.TLS.Domain
		if fqdn == "" {
			fqdn = s.config.FQDN
		}
		certMgr := casssl.NewCertManager(s.config.ConfigDir, fqdn)
		certMgr.SetEmail(s.config.TLS.Email)
		certMgr.SetStaging(s.config.TLS.Staging)
		certMgr.SetChallengePorts(s.config.HTTPPort, s.config.HTTPSPort)
		if s.config.TLS.Challenge != "" {
			if err := certMgr.SetChallengeType(s.config.TLS.Challenge); err != nil {
				_ = listener.Close()
				return fmt.Errorf("configure TLS challenge: %w", err)
			}
		}
		if s.config.TLS.Challenge == "dns-01" {
			if err := certMgr.SetDNSProvider(s.config.TLS.DNSProvider, s.config.TLS.LetsEncrypt.DNSCredentials); err != nil {
				_ = listener.Close()
				return fmt.Errorf("configure DNS challenge provider: %w", err)
			}
			if err := certMgr.ValidateDNSProvider(); err != nil {
				_ = listener.Close()
				return fmt.Errorf("validate DNS challenge provider: %w", err)
			}
		}
		if loadErr := certMgr.LoadCertificate(); loadErr != nil {
			log.Printf("WARN: TLS cert not found (%v); requesting from Let's Encrypt", loadErr)
			if reqErr := certMgr.RequestNewCertificate(); reqErr != nil {
				_ = listener.Close()
				return fmt.Errorf("TLS certificate unavailable: %w", reqErr)
			}
		}
		minTLS := uint16(tls.VersionTLS12)
		if s.config.TLS.MinVersion == "1.3" {
			minTLS = tls.VersionTLS13
		}
		tlsCfg := &tls.Config{
			GetCertificate: certMgr.GetCertificate,
			MinVersion:     minTLS,
		}
		if dualPort {
			httpsAddr := net.JoinHostPort(bindAddress, fmt.Sprint(s.config.HTTPSPort))
			httpsListener, err = net.Listen("tcp", httpsAddr)
			if err != nil {
				_ = listener.Close()
				return fmt.Errorf("failed to bind HTTPS listener %s: %w", httpsAddr, err)
			}
			httpsListener = tls.NewListener(httpsListener, tlsCfg)
		} else {
			listener = tls.NewListener(listener, tlsCfg)
		}

		// Start the legacy port-80 redirect for single-port TLS configurations.
		redirectAddr := net.JoinHostPort(bindAddress, "80")
		redirectSrv := &http.Server{
			Addr:         redirectAddr,
			Handler:      s.httpRedirectHandler(handler),
			ReadTimeout:  readTimeout,
			WriteTimeout: writeTimeout,
		}
		if !dualPort && s.config.Port != 80 {
			go func() {
				log.Printf("HTTP→HTTPS redirect listening on %s", redirectAddr)
				if listenErr := redirectSrv.ListenAndServe(); listenErr != nil && listenErr != http.ErrServerClosed {
					log.Printf("WARN: HTTP redirect server error: %v", listenErr)
				}
			}()
		}
	}

	if err := dropPrivileges(s.config.User, s.config.Group); err != nil {
		_ = listener.Close()
		if httpsListener != nil {
			_ = httpsListener.Close()
		}
		return fmt.Errorf("failed to drop privileges: %w", err)
	}

	// Channel for server errors
	serverErrors := make(chan error, 1)

	// Start server in goroutine
	go func() {
		log.Printf("Server starting on %s", addr)
		serverErrors <- s.server.Serve(listener)
	}()
	if httpsListener != nil {
		s.httpsServer = &http.Server{Addr: net.JoinHostPort(bindAddress, fmt.Sprint(s.config.HTTPSPort)), Handler: handler, ReadTimeout: readTimeout, WriteTimeout: writeTimeout, IdleTimeout: idleTimeout}
		go func() {
			log.Printf("HTTPS server starting on %s", s.httpsServer.Addr)
			serverErrors <- s.httpsServer.Serve(httpsListener)
		}()
	}
	if s.candidateReadyCallback != nil {
		go s.waitForCandidateReadiness(runCtx, listener, httpsListener)
	}

	i2pCtx, i2pCancel := context.WithCancel(context.Background())
	i2pUpdates := make(chan i2p.Config, 1)
	i2pDone := make(chan struct{})
	go func() {
		defer close(i2pDone)
		s.runI2PManager(i2pCtx, s.makeI2PConfig(s.config.I2P), handler, readTimeout, writeTimeout, idleTimeout, i2pUpdates)
	}()
	defer func() {
		i2pCancel()
		<-i2pDone
	}()

	// Start the dedicated Tor hidden service asynchronously after the clearnet listener is live.
	torCtx, torCancel := context.WithCancel(context.Background())
	torDone := make(chan struct{})
	defer func() { torCancel(); <-torDone }()
	torActions := s.torActions
	torUpdates := make(chan config.TorConfig, 1)
	torBinary := castor.FindBinary(s.config.Tor.Binary)
	s.torMu.Lock()
	if torBinary == "" {
		s.torStatus = "disabled"
	} else {
		s.torStatus = "starting"
	}
	s.torMu.Unlock()
	go func() {
		defer close(torDone)
		if torBinary == "" {
			return
		}
		s.runTorManager(torCtx, torConfigFromServer(s.config.Tor), handler, readTimeout, writeTimeout, idleTimeout, torActions, torUpdates)
	}()
	onion, i2pAddress := "", ""
	if s.startupBanner != nil {
		onion, i2pAddress = s.startupBanner()
	}
	s.logStartupOverlayAddresses(runCtx, onion, i2pAddress)

	// Start polling server.yml for external edits and hot-reload what we
	// can in place (AI.md PART 8 — Smart Config Reload; polling, not fsnotify).
	s.configManager = config.NewConfigManager(s.config.ConfigDir, s.config)
	s.configManager.URLDetectionHook = func(next config.URLDetectionConfig) {
		s.urlLearning.updateOptions(next)
	}
	s.configManager.I2PConfigHook = func(next config.I2PConfig) {
		updated := s.makeI2PConfig(next)
		if s.scheduler != nil && !next.Enabled {
			_ = s.scheduler.DisableTask("i2p_health")
		}
		s.i2pUpdateMu.Lock()
		select {
		case i2pUpdates <- updated:
		default:
			select {
			case <-i2pUpdates:
			default:
			}
			i2pUpdates <- updated
		}
		s.i2pUpdateMu.Unlock()
	}
	s.configManager.TorConfigHook = func(next config.TorConfig) {
		select {
		case torUpdates <- next:
		default:
			select {
			case <-torUpdates:
			default:
			}
			torUpdates <- next
		}
	}
	configManagerDone = s.configManager.Start(runCtx)

	// Channel for OS signals
	shutdown, stopSignals := appsignal.Notify()
	defer stopSignals()

	// SIGUSR1 (log rotation) and SIGHUP (config reload) — Unix only.
	extraSignalsDone = setupExtraSignals(runCtx, s)

	// Wait for shutdown signal or server error
	select {
	case err := <-serverErrors:
		return fmt.Errorf("server error: %w", err)
	case sig := <-shutdown:
		log.Printf("Received signal %v, shutting down gracefully...", sig)
	case <-s.updateRestartCh:
		log.Printf("Staged update requires a supervised restart; shutting down gracefully...")
	case <-runCtx.Done():
		log.Printf("Run context canceled; shutting down gracefully...")
	}
	cancelRun()
	s.shuttingDown.Store(true)
	if configManagerDone != nil {
		<-configManagerDone
		configManagerDone = nil
	}
	if extraSignalsDone != nil {
		<-extraSignalsDone
		extraSignalsDone = nil
	}

	// Stop Tor and I2P before draining HTTP requests.
	torCancel()
	<-torDone
	i2pCancel()
	<-i2pDone
	if torService := s.currentTor(); torService != nil {
		if err := torService.Close(); err != nil {
			log.Printf("[Tor] shutdown error: %v", err)
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.server.Shutdown(shutdownCtx); err != nil {
		_ = s.server.Close()
		return fmt.Errorf("could not stop server gracefully: %w", err)
	}
	if s.httpsServer != nil {
		if err := s.httpsServer.Shutdown(shutdownCtx); err != nil {
			_ = s.httpsServer.Close()
			return fmt.Errorf("could not stop HTTPS server gracefully: %w", err)
		}
	}

	if s.updateRestartRequested.Load() {
		return update.ErrRestartRequired
	}
	return nil
}

func (s *Server) waitForCandidateReadiness(ctx context.Context, listener, httpsListener net.Listener) {
	probeListener := listener
	scheme := "http"
	if httpsListener != nil {
		probeListener = httpsListener
		scheme = "https"
	} else if s.config.TLS.Enabled || s.config.HTTPSPort > 0 {
		scheme = "https"
	}
	host, port, err := net.SplitHostPort(probeListener.Addr().String())
	if err != nil {
		log.Printf("ERROR: cannot resolve local readiness listener")
		return
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.IsUnspecified() {
		if ip.To4() != nil {
			host = "127.0.0.1"
		} else {
			host = "::1"
		}
	}
	base := strings.TrimRight(s.config.BaseURL, "/")
	if base == "/" {
		base = ""
	}
	probeURL := scheme + "://" + net.JoinHostPort(host, port) + base + s.config.APIBasePath() + "/server/healthz"
	transport := &http.Transport{Proxy: nil}
	if scheme == "https" {
		// The probe is pinned to this process's bound local listener; the marker
		// records availability and is never accepted as update authorization.
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	defer transport.CloseIdleConnections()
	for {
		request, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		if requestErr == nil {
			response, requestErr := client.Do(request)
			if requestErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
				_ = response.Body.Close()
				if response.StatusCode == http.StatusOK {
					if callbackErr := s.candidateReadyCallback(); callbackErr != nil {
						log.Printf("ERROR: candidate readiness marker could not be written: %v", callbackErr)
					} else {
						log.Printf("INFO: candidate update passed local readiness")
					}
					return
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func warmBlocklistSummary(ctx context.Context, target cache.Cache, manager *blocklist.Manager) error {
	if target == nil || manager == nil {
		return nil
	}
	data, err := json.Marshal(manager.Summary())
	if err != nil {
		return err
	}
	return target.Set(ctx, "security:blocklist", data, time.Hour)
}

func (s *Server) setI2PStatus(status string) {
	s.i2pMu.Lock()
	s.i2pStatus = status
	s.i2pMu.Unlock()
}

func i2pRequestHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.Clone(context.WithValue(r.Context(), i2pRequestContextKey{}, true))
		r.Header = r.Header.Clone()
		for key := range r.Header {
			lower := strings.ToLower(key)
			if strings.HasPrefix(lower, "x-i2p-") || strings.HasPrefix(lower, "x-forwarded-") || lower == "x-real-ip" || lower == "x-real-host" || lower == "x-original-host" || lower == "x-url-scheme" || lower == "x-script-name" || lower == "forwarded" {
				r.Header.Del(key)
			}
		}
		r.RemoteAddr = "127.0.0.2:1"
		next.ServeHTTP(w, r)
	})
}

type i2pRequestContextKey struct{}

func (s *Server) makeI2PConfig(c config.I2PConfig) i2p.Config {
	return i2p.Config{Enabled: c.Enabled, Binary: c.Binary, SAMAddress: c.SAMAddress, ConfigDir: s.config.ConfigDir, DataDir: s.config.DataDir, LogDir: s.config.LogDir, VirtualPort: c.VirtualPort, InboundLength: c.InboundLength, OutboundLength: c.OutboundLength, InboundQuantity: c.InboundQuantity, OutboundQuantity: c.OutboundQuantity, SignatureType: c.SignatureType, BootstrapTimeout: c.BootstrapTimeout, StateHook: func(state string) {
		if state != "running" {
			s.setI2PStatus(state)
		}
	}}
}

func (s *Server) runI2PManager(ctx context.Context, cfg i2p.Config, handler http.Handler, readTimeout, writeTimeout, idleTimeout time.Duration, updates <-chan i2p.Config) {
	backoff := 5 * time.Second
	wait := func(delay time.Duration) (i2p.Config, bool, bool) {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return cfg, false, false
		case next := <-updates:
			return next, true, true
		case <-timer.C:
			return cfg, true, false
		}
	}
	closeBackend := func(server *http.Server, listener net.Listener) {
		if server != nil {
			_ = server.Close()
		}
		if listener != nil {
			_ = listener.Close()
		}
		s.i2pMu.Lock()
		if s.i2pServer == server {
			s.i2pServer = nil
			s.i2pListener = nil
		}
		s.i2pMu.Unlock()
	}
	for ctx.Err() == nil {
		if !cfg.Enabled {
			s.setI2PStatus("disabled")
			s.i2pMu.Lock()
			s.i2pProvider = ""
			s.i2pMu.Unlock()
			next, ok, _ := wait(24 * time.Hour)
			if !ok {
				return
			}
			cfg = next
			continue
		}
		s.setI2PStatus("starting")
		provider, _, _ := i2p.Resolve(cfg)
		s.i2pMu.Lock()
		s.i2pProvider = provider
		s.i2pMu.Unlock()
		if provider == "" {
			s.setI2PStatus("no_provider")
			if s.scheduler != nil {
				_ = s.scheduler.DisableTask("i2p_health")
			}
			next, ok, _ := wait(30 * time.Second)
			if !ok {
				return
			}
			cfg = next
			continue
		}
		if s.scheduler != nil {
			_ = s.scheduler.EnableTask("i2p_health")
		}
		listener, err := i2p.ListenBackend()
		if err != nil {
			s.setI2PStatus("error")
			log.Printf("WARN: I2P backend listener unavailable")
			next, ok, updated := wait(backoff)
			if !ok {
				return
			}
			cfg = next
			if updated {
				backoff = 5 * time.Second
			} else {
				backoff = min(backoff*2, 300*time.Second)
			}
			continue
		}
		backend := &http.Server{Handler: i2pRequestHandler(handler), ReadTimeout: readTimeout, WriteTimeout: writeTimeout, IdleTimeout: idleTimeout}
		serveErrors := make(chan error, 1)
		go func() { serveErrors <- backend.Serve(listener) }()
		s.i2pMu.Lock()
		s.i2pServer = backend
		s.i2pListener = listener
		s.i2pMu.Unlock()
		cfg.StateHook = func(state string) {
			if state != "running" {
				s.setI2PStatus(state)
			}
		}
		startCtx, cancelStart := context.WithCancel(ctx)
		started := make(chan struct {
			service *i2p.Service
			err     error
		}, 1)
		go func() {
			svc, startErr := i2p.Start(startCtx, cfg, listener.Addr().(*net.TCPAddr).Port)
			started <- struct {
				service *i2p.Service
				err     error
			}{svc, startErr}
		}()
		var svc *i2p.Service
		select {
		case <-ctx.Done():
			cancelStart()
			result := <-started
			if result.service != nil {
				_ = result.service.Close()
			}
			closeBackend(backend, listener)
			return
		case next := <-updates:
			cancelStart()
			result := <-started
			if result.service != nil {
				_ = result.service.Close()
			}
			closeBackend(backend, listener)
			cfg = next
			backoff = 5 * time.Second
			continue
		case result := <-started:
			cancelStart()
			svc, err = result.service, result.err
		}
		if err != nil {
			closeBackend(backend, listener)
			if !errors.Is(err, context.Canceled) {
				s.setI2PStatus("error")
				log.Printf("WARN: I2P startup failed: %v", err)
			}
			if delay := i2p.RetryDelay(err); delay > 0 {
				backoff = delay
			}
			next, ok, updated := wait(backoff)
			if !ok {
				return
			}
			cfg = next
			if updated {
				backoff = 5 * time.Second
			} else if backoff < 300*time.Second {
				backoff = min(backoff*2, 300*time.Second)
			}
			continue
		}
		s.i2pMu.Lock()
		s.i2pService = svc
		s.i2pMu.Unlock()
		s.setI2PStatus("running")
		backoff = 5 * time.Second
		ticker := time.NewTicker(30 * time.Second)
		restart := false
		for !restart {
			select {
			case <-ctx.Done():
				ticker.Stop()
				_ = svc.Close()
				s.i2pMu.Lock()
				s.i2pService = nil
				s.i2pMu.Unlock()
				closeBackend(backend, listener)
				return
			case next := <-updates:
				ticker.Stop()
				_ = svc.Close()
				s.i2pMu.Lock()
				s.i2pService = nil
				s.i2pMu.Unlock()
				closeBackend(backend, listener)
				cfg = next
				backoff = 5 * time.Second
				restart = true
			case serveErr := <-serveErrors:
				ticker.Stop()
				_ = svc.Close()
				s.i2pMu.Lock()
				s.i2pService = nil
				s.i2pMu.Unlock()
				closeBackend(backend, listener)
				if serveErr != http.ErrServerClosed {
					s.setI2PStatus("error")
					log.Printf("WARN: I2P backend listener stopped")
				}
				restart = true
			case <-ticker.C:
				if healthErr := svc.Health(ctx); healthErr != nil {
					ticker.Stop()
					_ = svc.Close()
					s.i2pMu.Lock()
					s.i2pService = nil
					s.i2pMu.Unlock()
					closeBackend(backend, listener)
					s.setI2PStatus("error")
					log.Printf("WARN: I2P provider failed; retrying with backoff")
					restart = true
				}
			}
		}
		if ctx.Err() != nil {
			return
		}
		if cfg.Enabled {
			next, ok, updated := wait(backoff)
			if !ok {
				return
			}
			cfg = next
			if updated {
				backoff = 5 * time.Second
			} else if backoff < 300*time.Second {
				backoff = min(backoff*2, 300*time.Second)
			}
		}
	}
}

// setupRoutes configures HTTP routes using chi (PART 13 — every web page has a corresponding API endpoint).
func (s *Server) setupRoutes() http.Handler {
	r := chi.NewRouter()
	s.routeRegistry = swagger.NewRegistry()
	for _, control := range []struct {
		method, path, operationID string
	}{{http.MethodGet, "/server/tor/status", "torStatus"}, {http.MethodPost, "/server/tor/validate", "torValidate"}, {http.MethodPost, "/server/tor/restart", "torRestart"}, {http.MethodPost, "/server/tor/regenerate", "torRegenerate"}, {http.MethodPost, "/server/tor/vanity/start", "torVanityStart"}, {http.MethodPost, "/server/tor/vanity/stop", "torVanityStop"}, {http.MethodPost, "/server/tor/vanity/apply", "torVanityApply"}, {http.MethodPost, "/server/tor/import-keys", "torImportKeys"}} {
		s.addAPIRoute(r, control.method, control.path, control.operationID, "Local Tor control operation", "none", false, true, http.HandlerFunc(s.handleTorControl))
	}

	// Metrics endpoints are internal and require per-service tokens by default.
	if s.metrics != nil && s.config.Metrics.Enabled {
		for _, base := range []string{"/server/metrics", s.config.APIBasePath() + "/server/metrics", "/api/metrics"} {
			s.addMetricsRoutes(r, base)
		}
		if s.config.Metrics.Root.Enabled {
			s.addMetricsRoutes(r, "/metrics")
		}
		if custom := s.config.Metrics.Endpoint; custom != "" && custom != "/metrics" && custom != "/server/metrics" {
			s.addAPIRoute(r, http.MethodGet, custom, "metricsScrape", "Prometheus metrics scrape", "service", false, true, s.handleMetricsService("prometheus"))
		}
		log.Printf("[Metrics] Service endpoints enabled")
	}

	// API base path from config (AI.md PART 14 — never hardcode v1)
	apiBase := s.config.APIBasePath()
	s.addAPIRouteWithResponse(r, http.MethodGet, apiBase, "getAPIRoot", "API endpoint overview", "none", true, false, rootAPIResponseData{}, http.HandlerFunc(s.handleRootAPI))
	s.addAPIRouteWithResponse(r, http.MethodGet, apiBase+"/homepage", "getHomepage", "Homepage API overview", "none", true, false, rootAPIResponseData{}, http.HandlerFunc(s.handleRootAPI))
	s.addAPIRoute(r, http.MethodPost, apiBase+"/server/mcp", "mcpEndpoint", "Model Context Protocol endpoint", "token", false, false, http.HandlerFunc(s.handleMCP))
	s.addAPIRoute(r, http.MethodPost, "/api/mcp", "mcpAlias", "Model Context Protocol endpoint alias", "token", false, false, http.HandlerFunc(s.handleMCP))
	s.addAPIRoute(r, http.MethodPost, "/mcp", "mcpRootAlias", "Model Context Protocol endpoint alias", "token", false, false, http.HandlerFunc(s.handleMCP))

	// Health check endpoints (PART 13)
	r.Get("/server/healthz", s.handleHealth)
	s.addAPIRouteModel(r, swagger.Route{Method: http.MethodGet, Path: apiBase + "/server/healthz", OperationID: "getHealth", Summary: "Health check", Auth: "none", Listed: true, Response: HealthResponse{}, Handler: http.HandlerFunc(s.handleHealth)})
	s.addAPIRouteModel(r, swagger.Route{Method: http.MethodGet, Path: apiBase + "/server/healthz.txt", OperationID: "getHealthText", Summary: "Health check as plain text", Auth: "none", Listed: true, Response: "", ContentType: "text/plain", Handler: http.HandlerFunc(s.handleHealth)})
	// Unversioned API alias — always enabled, machine-friendly versionless probing (AI.md PART 13/14)
	s.addAPIRoute(r, http.MethodGet, "/api/healthz", "getHealthAlias", "Unversioned health check", "none", false, false, http.HandlerFunc(s.handleHealth))
	// Root alias for load-balancer probes — only when server.healthz.root.enabled: true
	if s.config.Healthz.Root.Enabled {
		r.Get("/healthz", s.handleHealth)
	}

	// Static assets — CSS, JS (embedded at compile time, served under /static/)
	r.Handle("/static/*", staticFileServer(s))

	// SEO & Security files (PART 14, PART 16) — required
	r.Get("/sitemap.xml", s.handleSitemap)
	r.Get("/robots.txt", s.handleRobotsTxt)

	// Well-known namespace (AI.md PART 14) — strict allowlist with method enforcement
	// Only GET/HEAD allowed; unknown entries return 404; no directory listing.
	r.Route("/.well-known", func(wk chi.Router) {
		wk.Use(wellKnownMethodCheck)
		wk.Get("/security.txt", s.handleSecurityTxt)
		wk.Get("/pgp-key.asc", s.handlePGPPublicKey)
		wk.Get("/llms.txt", s.handleLLMsTxt)
		// Catch-all for unsupported well-known entries — returns 404
		wk.Get("/*", s.handleWellKnownNotFound)
		// Directory listing disabled — /.well-known/ itself returns 404
		wk.Get("/", s.handleWellKnownNotFound)
	})
	// Also serve llms.txt at root per spec
	r.Get("/llms.txt", s.handleLLMsTxt)

	// PWA support (PART 16) — manifest, versioned service worker, translated fallback strings
	r.Get("/manifest.json", s.handleManifest)
	r.Get("/sw.js", s.handleServiceWorker)
	r.Get("/offline-strings.json", s.handleOfflineStrings)

	// Public content pages
	r.Get("/server", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/server/about", http.StatusMovedPermanently)
	})
	r.Get("/server/about", s.handleAboutPage)
	r.Get("/about", s.handleAboutPage)
	s.addAPIRouteWithResponse(r, http.MethodGet, apiBase+"/server/about", "getAbout", "About this server", "none", true, false, struct {
		Title   string `json:"title"`
		Content string `json:"content"`
		Format  string `json:"format"`
	}{}, http.HandlerFunc(s.handleAboutAPI))
	r.Get("/server/docs", s.handleDocsPage)
	r.Get("/docs", s.handleDocsPage)

	// Privacy, Contact, Help, Terms pages (AI.md PART 16) — dual web/API routes
	r.Get("/server/privacy", s.handlePrivacyPage)
	s.addAPIRouteWithResponse(r, http.MethodGet, apiBase+"/server/privacy", "getPrivacy", "Privacy policy", "none", true, false, privacyAPIResponse{}, http.HandlerFunc(s.handlePrivacyAPI))
	r.Get("/server/contact", s.handleContactPage)
	r.Post("/server/contact", s.requireCSRF(s.handleContactPage))
	s.addAPIRouteModel(r, swagger.Route{Method: http.MethodGet, Path: apiBase + "/server/contact", OperationID: "getContact", Summary: "Contact information", Auth: "none", Listed: true, Response: swagger.APIResponseModel{}, ResponseData: contactAPIResponse{}, Request: struct {
		SecurityID string `json:"security_id,omitempty"`
	}{}, Handler: http.HandlerFunc(s.handleContactAPI)})
	s.addAPIRoute(r, http.MethodGet, apiBase+"/server/auth/check", "checkAuth", "Check bearer token kind", "token", false, false, http.HandlerFunc(s.handleAuthCheckAPI))
	s.addAPIRoute(r, http.MethodPost, apiBase+"/server/contact", "submitContact", "Submit a contact request", "none", true, false, http.HandlerFunc(s.handleContactAPI))
	r.Get("/server/security/report/{tracking_id}", s.handleSecurityReportStatus)
	// Anonymous owner tokens (AI.md PART 12 — Owner Token Management).
	r.Get("/server/preferences", s.handlePreferencesPage)
	r.Post("/server/preferences", s.requireCSRF(s.handlePreferencesPage))
	s.addAPIRoute(r, http.MethodGet, apiBase+"/server/preferences", "getPreferences", "Read browser preferences", "none", true, false, http.HandlerFunc(s.handlePreferencesAPI))
	s.addAPIRoute(r, http.MethodPost, apiBase+"/server/preferences", "updatePreferences", "Update browser preferences", "none", true, false, http.HandlerFunc(s.handlePreferencesAPI))
	r.Get("/server/preferences/sync", s.handlePreferencesSyncPage)
	r.Post("/server/preferences/sync", s.requireCSRF(s.handlePreferencesSyncPage))
	s.addAPIRoute(r, http.MethodGet, apiBase+"/server/preferences/sync", "getPreferenceSync", "Export browser preferences", "none", true, false, http.HandlerFunc(s.handlePreferencesSyncAPI))
	r.Get("/server/preferences/sync/import", s.handlePreferencesSyncImportPage)
	s.addAPIRoute(r, http.MethodGet, apiBase+"/server/preferences/sync/import", "importPreferenceSync", "Import browser preferences", "none", true, false, http.HandlerFunc(s.handlePreferencesSyncImportAPI))
	r.Method(http.MethodGet, "/server/preferences/tokens", s.refreshOwnerCookie(http.HandlerFunc(s.handleOwnerTokensPage)))
	r.Method(http.MethodPost, "/server/preferences/token/create", s.refreshOwnerCookie(s.strictRateLimit(s.requireCSRF(s.handleIssuePrimaryTokenPage))))
	r.Method(http.MethodPost, "/server/preferences/token/restore", s.refreshOwnerCookie(s.strictRateLimit(s.requireCSRF(s.handleRestoreOwnerTokenPage))))
	r.Method(http.MethodPost, "/server/preferences/token/reveal", s.refreshOwnerCookie(s.strictRateLimit(s.requireCSRF(s.handleRevealPrimaryTokenPage))))
	r.Method(http.MethodPost, "/server/preferences/token/rotate", s.refreshOwnerCookie(s.strictRateLimit(s.requireCSRF(s.handleRotateTokenPage))))
	r.Method(http.MethodPost, "/server/preferences/token/revoke", s.refreshOwnerCookie(s.strictRateLimit(s.requireCSRF(s.handleRevokePrimaryTokenPage))))
	r.Method(http.MethodPost, "/server/preferences/tokens", s.refreshOwnerCookie(s.requireCSRF(s.handleCreateLinkedTokenPage)))
	r.Method(http.MethodPost, "/server/preferences/tokens/{token_id}/reveal", s.refreshOwnerCookie(s.strictRateLimit(s.requireCSRF(s.handleRevealLinkedTokenPage))))
	r.Method(http.MethodPost, "/server/preferences/tokens/{token_id}/rotate", s.refreshOwnerCookie(s.strictRateLimit(s.requireCSRF(s.handleRotateTokenPage))))
	r.Method(http.MethodPost, "/server/preferences/tokens/{token_id}/update", s.refreshOwnerCookie(s.requireCSRF(s.handleUpdateLinkedTokenPage)))
	r.Method(http.MethodPost, "/server/preferences/tokens/{token_id}/revoke", s.refreshOwnerCookie(s.requireCSRF(s.handleRevokeLinkedTokenPage)))
	r.Method(http.MethodPost, "/server/preferences/token/forget", s.refreshOwnerCookie(s.requireCSRF(s.handleForgetOwnerTokenPage)))
	s.addAPIRoute(r, http.MethodGet, apiBase+"/server/preferences/tokens", "listOwnerTokens", "List owner tokens", "owner", true, false, http.HandlerFunc(s.handleListOwnerTokensAPI))
	s.addAPIRouteStatus(r, http.MethodPost, apiBase+"/server/preferences/tokens/primary", "issuePrimaryToken", "Issue the primary token", "none", true, false, http.StatusCreated, s.strictRateLimit(s.handleIssuePrimaryTokenAPI))
	s.addAPIRoute(r, http.MethodPost, apiBase+"/server/preferences/tokens/primary/reveal", "revealPrimaryToken", "Reveal the primary token", "owner", true, false, s.strictRateLimit(s.handleRevealPrimaryTokenAPI))
	s.addAPIRoute(r, http.MethodPost, apiBase+"/server/preferences/tokens/primary/rotate", "rotatePrimaryToken", "Rotate the primary token", "owner", true, false, s.strictRateLimit(s.handleRotatePrimaryTokenAPI))
	s.addAPIRoute(r, http.MethodDelete, apiBase+"/server/preferences/tokens/primary", "revokePrimaryToken", "Revoke the primary token", "owner", true, false, s.strictRateLimit(s.handleRevokePrimaryTokenAPI))
	s.addAPIRouteStatus(r, http.MethodPost, apiBase+"/server/preferences/tokens", "createLinkedToken", "Create a linked token", "owner", true, false, http.StatusCreated, http.HandlerFunc(s.handleCreateLinkedTokenAPI))
	s.addAPIRoute(r, http.MethodPost, apiBase+"/server/preferences/tokens/{token_id}/reveal", "revealLinkedToken", "Reveal a linked token", "owner", true, false, s.strictRateLimit(s.handleRevealLinkedTokenAPI))
	s.addAPIRoute(r, http.MethodPost, apiBase+"/server/preferences/tokens/{token_id}/rotate", "rotateLinkedToken", "Rotate a linked token", "owner", true, false, s.strictRateLimit(s.handleRotateLinkedTokenAPI))
	s.addAPIRoute(r, http.MethodPatch, apiBase+"/server/preferences/tokens/{token_id}", "updateLinkedToken", "Update a linked token", "owner", true, false, http.HandlerFunc(s.handleUpdateLinkedTokenAPI))
	s.addAPIRoute(r, http.MethodDelete, apiBase+"/server/preferences/tokens/{token_id}", "revokeLinkedToken", "Revoke a linked token", "owner", true, false, http.HandlerFunc(s.handleRevokeLinkedTokenAPI))
	r.Get("/server/help", s.handleHelpPage)
	s.addAPIRouteWithResponse(r, http.MethodGet, apiBase+"/server/help", "getHelp", "Server help", "none", true, false, helpAPIResponse{}, http.HandlerFunc(s.handleHelpAPI))
	r.Get("/server/help/mcp", s.handleMCPHelpPage)
	s.addAPIRouteWithResponse(r, http.MethodGet, apiBase+"/server/help/mcp", "getMCPHelp", "MCP integration help", "none", true, false, mcpHelpAPIData{}, http.HandlerFunc(s.handleMCPHelpAPI))
	r.Get("/server/terms", s.handleTermsPage)
	s.addAPIRouteWithResponse(r, http.MethodGet, apiBase+"/server/terms", "getTerms", "Terms of service", "none", true, false, struct {
		Title   string `json:"title"`
		Content string `json:"content"`
		Format  string `json:"format"`
	}{}, http.HandlerFunc(s.handleTermsAPI))
	r.Get("/server/dpo", s.handleDPOPage)
	s.addAPIRouteWithResponse(r, http.MethodGet, apiBase+"/server/dpo", "getDPO", "Data protection officer contact", "none", true, false, dpoAPIResponse{}, http.HandlerFunc(s.handleDPOAPI))
	r.Get("/server/security", s.handleSecurityPage)
	r.Get("/server/security/policy", s.handleSecurityPolicyPage)
	r.Get("/server/security/thanks", s.handleSecurityThanksPage)
	s.addAPIRouteWithResponse(r, http.MethodGet, apiBase+"/server/security", "getSecurity", "Security policy information", "none", true, false, securityAPIResponse{}, http.HandlerFunc(s.handleSecurityAPI))
	s.addAPIRouteWithResponse(r, http.MethodGet, apiBase+"/server/security/policy", "getSecurityPolicy", "Security disclosure policy", "none", true, false, securityPolicyAPIResponse{}, http.HandlerFunc(s.handleSecurityPolicyAPI))
	s.addAPIRouteWithResponse(r, http.MethodGet, apiBase+"/server/security/thanks", "getSecurityThanks", "Security acknowledgments", "none", true, false, securityThanksAPIResponse{}, http.HandlerFunc(s.handleSecurityThanksAPI))

	// Cookie consent / CCPA opt-out (AI.md PART 16)
	r.Post("/server/consent", s.requireCSRF(s.handleConsent))
	r.Post("/server/ccpa", s.requireCSRF(s.handleCCPA))

	// Site banner / announcements dismissal (AI.md PART 16)
	r.Post("/server/announcements/dismiss", s.requireCSRF(s.handleAnnouncementDismiss))

	// Swagger/OpenAPI endpoints (AI.md PART 14)
	r.Get("/server/docs/swagger", s.handleSwaggerUI)
	s.addAPIRouteModel(r, swagger.Route{Method: http.MethodGet, Path: "/api/swagger", OperationID: "getOpenAPIAlias", Summary: "OpenAPI specification", Auth: "none", Listed: false, Response: swagger.OpenAPISpec{}, Handler: http.HandlerFunc(s.handleSwaggerJSON)})
	s.addAPIRouteModel(r, swagger.Route{Method: http.MethodGet, Path: apiBase + "/server/swagger", OperationID: "getOpenAPI", Summary: "OpenAPI specification", Auth: "none", Listed: false, Response: swagger.OpenAPISpec{}, Handler: http.HandlerFunc(s.handleSwaggerJSON)})

	// GraphQL endpoints (AI.md PART 14)
	r.Get("/server/docs/graphql", s.handleGraphiQL)
	r.Post("/server/docs/graphql", s.requireCSRF(s.handleGraphiQL))
	s.addAPIRouteModel(r, swagger.Route{Method: http.MethodPost, Path: "/api/graphql", OperationID: "executeGraphQLAlias", Summary: "Execute a GraphQL query", Auth: "none", Request: graphql.GraphQLRequest{}, Response: graphql.GraphQLResponse{}, Handler: http.HandlerFunc(s.handleGraphQL)})
	s.addAPIRouteModel(r, swagger.Route{Method: http.MethodGet, Path: "/api/graphql", OperationID: "queryGraphQLAlias", Summary: "Execute a GraphQL query over GET", Auth: "none", Request: struct {
		Query         string `json:"query"`
		OperationName string `json:"operationName,omitempty"`
		Variables     string `json:"variables,omitempty"`
	}{}, Response: graphql.GraphQLResponse{}, Handler: http.HandlerFunc(s.handleGraphQL)})
	s.addAPIRouteModel(r, swagger.Route{Method: http.MethodPost, Path: apiBase + "/server/graphql", OperationID: "executeGraphQL", Summary: "Execute a GraphQL query", Auth: "none", Request: graphql.GraphQLRequest{}, Response: graphql.GraphQLResponse{}, Handler: http.HandlerFunc(s.handleGraphQL)})
	s.addAPIRouteModel(r, swagger.Route{Method: http.MethodGet, Path: apiBase + "/server/graphql", OperationID: "queryGraphQL", Summary: "Execute a GraphQL query over GET", Auth: "none", Request: struct {
		Query         string `json:"query"`
		OperationName string `json:"operationName,omitempty"`
		Variables     string `json:"variables,omitempty"`
	}{}, Response: graphql.GraphQLResponse{}, Handler: http.HandlerFunc(s.handleGraphQL)})

	// WHOIS lookup form-submission fallback (no-JS browsers, curl, wget)
	r.Get("/whois", s.handleWHOISPage)
	r.Post("/whois", s.requireCSRF(s.handleWHOISPage))

	// Owner/registrant search — web and API (public, rate-limited)
	r.Get("/whois/search", s.handleWHOISOwnerSearch)
	s.addAPIRouteModel(r, swagger.Route{Method: http.MethodGet, Path: apiBase + "/whois/search", OperationID: "ownerSearch", Summary: "Search local lookup history by owner", Auth: "none", Listed: true, Request: struct {
		Owner string `json:"owner"`
		Page  int    `json:"page,omitempty"`
		Limit int    `json:"limit,omitempty"`
	}{}, Response: swagger.APIResponseModel{}, Handler: http.HandlerFunc(s.handleWHOISOwnerSearch)})

	// API — specific typed lookups (registered before generic wildcard)
	s.addAPIRoute(r, http.MethodGet, apiBase+"/whois/domain/{domain}", "domainLookup", "Domain WHOIS lookup", "none", true, false, http.HandlerFunc(s.handleWHOISDomainLookup))
	s.addAPIRoute(r, http.MethodGet, apiBase+"/whois/ip/{ip}", "ipLookup", "IP WHOIS lookup", "none", true, false, http.HandlerFunc(s.handleWHOISIPLookup))
	s.addAPIRoute(r, http.MethodGet, apiBase+"/whois/asn/{asn}", "asnLookup", "ASN WHOIS lookup", "none", true, false, http.HandlerFunc(s.handleWHOISASNLookup))
	s.addAPIRoute(r, http.MethodGet, apiBase+"/whois/validate/{query}", "validateQuery", "Validate a lookup query", "none", true, false, http.HandlerFunc(s.handleWHOISValidate))

	// API — generic WHOIS lookup (catch-all, after specific routes)
	s.addAPIRoute(r, http.MethodGet, apiBase+"/whois/{query}", "whoisLookup", "Automatic WHOIS lookup", "none", true, false, http.HandlerFunc(s.handleWHOIS))

	// API — Bulk lookup (requires server token)
	s.addAPIRouteModel(r, swagger.Route{Method: http.MethodPost, Path: apiBase + "/whois/bulk", OperationID: "bulkLookup", Summary: "Bulk WHOIS lookup", Auth: "operator", Listed: false, Request: struct {
		Queries []string `json:"queries"`
	}{}, Response: swagger.APIResponseModel{}, Handler: s.requireToken(s.handleWHOISBulkLookup)})

	// Autodiscover endpoint (PART 32) — non-versioned, public
	s.addAPIRouteWithResponse(r, http.MethodGet, "/api/autodiscover", "autodiscover", "Server autodiscovery", "none", true, false, AutodiscoverResponse{}, http.HandlerFunc(s.handleAutodiscover))
	s.addAPIRouteStatus(r, http.MethodPost, apiBase+"/server/reports/{name}", "browserReport", "Receive browser reports", "none", false, false, http.StatusNoContent, http.HandlerFunc(s.handleBrowserReport))

	// CLI binary download (PART 32) — public by default; streams prebuilt binaries
	binaryAuth := "none"
	var binaryHandler http.Handler = http.HandlerFunc(s.handleCLIBinaryDownload)
	if s.config.CLI.BinaryDownload.RequireAuth {
		binaryAuth = "operator"
		binaryHandler = s.requireToken(s.handleCLIBinaryDownload)
	}
	s.addAPIRouteModel(r, swagger.Route{Method: http.MethodGet, Path: apiBase + "/cli/binaries/{filename}", OperationID: "downloadCLIBinary", Summary: "Download CLI update", Auth: binaryAuth, Listed: false, Binary: "application/octet-stream", Response: swagger.APIResponseModel{}, Handler: binaryHandler})
	legacyCLIBinaryHandler := http.HandlerFunc(s.handleCLIBinaryDownload)
	if s.config.CLI.BinaryDownload.RequireAuth {
		legacyCLIBinaryHandler = s.requireToken(s.handleCLIBinaryDownload)
	}
	r.Method(http.MethodGet, "/cli/binaries/*", legacyCLIBinaryHandler)

	// API — utility (public)
	s.addAPIRouteWithResponse(r, http.MethodGet, apiBase+"/whois-servers", "listWhoisServers", "List WHOIS servers", "none", true, false, whoisServersAPIResponse{}, http.HandlerFunc(s.handleWhoisServers))
	s.addAPIRouteWithResponse(r, http.MethodGet, apiBase+"/server/stats", "getStats", "Server statistics", "none", true, false, statsAPIResponse{}, http.HandlerFunc(s.handleStats))

	// API — server operations (requires server token)
	s.addAPIRoute(r, http.MethodGet, apiBase+"/server/schedulers", "listSchedulerTasks", "List scheduler tasks", "operator", false, false, s.requireToken(s.handleSchedulerStatus))
	s.addAPIRoute(r, http.MethodPost, apiBase+"/server/schedulers/run", "runSchedulerTask", "Run a scheduler task", "operator", false, false, s.requireToken(s.handleSchedulerRun))
	s.addAPIRoute(r, http.MethodGet, apiBase+"/server/backups", "listBackups", "List backups", "operator", false, false, s.requireToken(s.handleBackupStatus))
	s.addAPIRoute(r, http.MethodPost, apiBase+"/server/backups/run", "createBackup", "Create a backup", "operator", false, false, s.requireToken(s.handleBackupRun))

	// Debug endpoints (PART 6) — registered only when --debug / DEBUG=true
	s.registerDebugRoutes(r)

	// Public web interface — root only; must come after all other routes
	r.Get("/", s.handlePublicWHOISPage)

	// Catch-all 404 for all unmatched paths
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := sitemapChildIndex(r.URL.Path); ok {
			if r.Method != http.MethodGet {
				s.renderStatusError(w, r, http.StatusMethodNotAllowed)
				return
			}
			s.handleSitemapChild(w, r)
			return
		}
		s.handleNotFound(w, r)
	})
	r.MethodNotAllowed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isAPIRoute(s, r.URL.Path) {
			writeRequestError(w, r, http.StatusMethodNotAllowed)
			return
		}
		s.renderStatusError(w, r, http.StatusMethodNotAllowed)
	}))

	s.apiRouter = r
	openAPISpec, err := swagger.RuntimeSpec("", Version, s.config.APIBasePath(), s.apiRoutes())
	if err == nil {
		s.openAPISpec = &openAPISpec
	} else {
		s.openAPISpec = nil
		log.Printf("[Swagger] Failed to load embedded OpenAPI snapshot: %v", err)
	}
	return s.offlineCacheSignal(s.baseURLRouter(apiContentNegotiation(r, s.apiRoutes)))
}

// setupMiddleware configures the middleware chain per AI.md PART 5.
// The last handler applied is the outermost wrapper and therefore runs FIRST on each request.
// Recovery wraps the complete chain; request context is attached before it runs.
// Execution order (first → last): RequestID → Logging → recovery → URLNormalize → PathSecurity →
// SecurityHeaders → Language → Allowlist → Blocklist → RateLimit → GeoIP → Auth → Metrics
func (s *Server) resolvedRequestOrigin(r *http.Request) string {
	proto, host, port := s.GetURLVars(r)
	if host == "" {
		return ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	origin, _ := normalizeCORSOrigin(proto + "://" + host)
	return origin
}

func (s *Server) corsRouteMethods(r *http.Request) []string {
	if s.apiRouter == nil {
		return nil
	}
	methods := []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
	matched := make([]string, 0, len(methods))
	for _, method := range methods {
		if s.apiRouter.Match(chi.NewRouteContext(), method, r.URL.Path) {
			matched = append(matched, method)
		}
	}
	return matched
}

func (s *Server) setupMiddleware(handler http.Handler) http.Handler {
	handler = s.submitReplayMiddleware(handler)
	if s.database != nil {
		next := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reason, _, active := s.database.MaintenanceStatus()
			if !active || r.URL.Path == "/healthz" || ((r.Method == http.MethodGet || r.Method == http.MethodHead) && IsMaintenanceReadOnlyPath(s.config, r.URL.Path)) {
				if active {
					w.Header().Set("X-Maintenance-Mode", "true")
					w.Header().Set("X-Maintenance-Reason", reason)
				}
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Maintenance-Mode", "true")
			w.Header().Set("X-Maintenance-Reason", reason)
			SendError(w, ErrMaintenance, "Service is in database maintenance mode")
		})
	}
	if s.metrics != nil {
		// Innermost (applied first) — outermost layer after Logging; sees every request after auth.
		handler = s.metrics.HTTPMiddleware(handler)
	}
	// 9. Authentication — annotates context with bearer-token status.
	handler = AuthMiddleware(handler)
	// 8. GeoIP country block/allow enforcement.
	handler = GeoIPMiddleware(s.geoip, s.config.GeoIP.DenyCountries, s.config.GeoIP.AllowCountries, s.config.TrustedProxies.Additional)(handler)
	// 7. Rate limiting — configured endpoint class plus global burst ceiling.
	handler = s.configuredRateLimitMiddleware(handler)
	// 6. Blocklist — blocks denied IPs before rate-limit accounting.
	handler = BlocklistManagerMiddleware(s.blocklists, s.config.Security.Blocklists.Action, s.config.Security.Blocklists.RejectMessage, s.config.Security.Blocklists.LogBlocked, s.config.TrustedProxies.Additional)(handler)
	// 5. Allowlist — enforces IP allowlist before blocklist.
	handler = AllowlistMiddleware(handler)
	// 4a. Request-language detection (project-specific, between security headers and allowlist).
	handler = s.languageMiddleware(handler)
	// 4. Security response headers + Sec-Fetch validation (AI.md PART 11).
	handler = SecFetchValidationMiddleware(handler)
	handler = securityHeadersMiddlewareWithLearned(s.config.FQDN, s.config.APIVersion, s.config.TLS.Enabled, s.config.Debug, s.config.TrustedProxies.Additional, s.config.Tracking.Type, s.CSPConnectOrigins, s.config.Web.Headers.NEL)(handler)
	// 3. CORS headers for API paths — handles OPTIONS preflight before route handlers.
	handler = CORSMiddleware(s.config.Cors, corsPolicyResolver{
		fqdnOrigin:    s.resolvedRequestOrigin,
		learnedOrigin: s.LearnedURLOrigins,
		routeMethods:  s.corsRouteMethods,
	})(handler)
	// 4. Path traversal check before security headers, authentication, and routing.
	handler = PathSecurityMiddleware(handler)
	// 3. URL normalization follows request ID assignment and request logging.
	handler = URLNormalizeMiddleware(handler)
	handler = s.recoveryMiddleware(handler)
	// 2. Logging wraps recovery, normalization, and path checks so early responses are logged.
	handler = s.LoggingMiddleware(handler)
	// 1. Request ID is outermost so every response and log entry has one.
	handler = RequestIDMiddleware(handler)
	return preserveOriginalPeer(withServerContext(s, handler))
}

// handleWHOIS handles WHOIS lookup requests.
func (s *Server) handleWHOIS(w http.ResponseWriter, r *http.Request) {
	// Extract query from path — use config-driven API base path
	prefix := s.config.APIBasePath() + "/whois/"
	path := strings.TrimPrefix(r.URL.Path, prefix)
	query := strings.TrimSpace(path)

	if query == "" {
		SendError(w, ErrBadRequest, "Query parameter required")
		return
	}

	// Validate query
	if err := whois.ValidateQuery(query); err != nil {
		SendError(w, ErrValidationFailed, fmt.Sprintf("Invalid query: %v", err))
		return
	}

	// Perform WHOIS lookup with cache
	result, err := s.lookupWHOIS(r.Context(), query)
	if err != nil {
		SendError(w, ErrServerError, fmt.Sprintf("WHOIS lookup failed: %v", err))
		return
	}

	SendSuccess(w, lookupResponseData(result))
}

// getPIDFilePath returns the PID file path based on privilege level (AI.md PART 23).
func (s *Server) getPIDFilePath() string {
	if s.pidFileOverride != "" {
		return filepath.Clean(s.pidFileOverride)
	}
	// System-wide PID file when running as root.
	if os.Geteuid() == 0 {
		return filepath.Join("/var/run", constants.InternalOrg, constants.InternalName, constants.InternalName+".pid")
	}
	// User-specific PID files live inside the resolved data directory so --data
	// and DATA_DIR continue to work after startup has resolved the paths.
	if s.config != nil && strings.TrimSpace(s.config.DataDir) != "" {
		return filepath.Join(s.config.DataDir, constants.InternalName+".pid")
	}
	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".local", "share", constants.InternalOrg, constants.InternalName, constants.InternalName+".pid")
}

// handleMetrics returns the Prometheus metrics handler.
// PART 20: /metrics endpoint (INTERNAL ONLY — never proxy to public).
// When metrics.token is set the Authorization header is validated with
// constant-time comparison (AI.md PART 11) to prevent timing attacks.
func (s *Server) handleMetrics() http.Handler {
	return s.handleMetricsService("prometheus")
}

func (s *Server) addMetricsRoutes(router chi.Router, base string) {
	operationPrefix := "metrics"
	if base != "/server/metrics" {
		operationPrefix += strings.ReplaceAll(base, "/", "_")
	}
	for _, service := range []string{"prometheus", "grafana", "loki"} {
		path := base + "/" + service
		operation := operationPrefix + strings.ToUpper(service[:1]) + service[1:]
		s.addAPIRoute(router, http.MethodGet, path, operation, "Internal "+service+" metrics", "service", false, true, s.handleMetricsService(service))
	}
	s.addAPIRoute(router, http.MethodGet, base, operationPrefix+"Scrape", "Prometheus metrics scrape", "service", false, true, s.handleMetricsService("prometheus"))
	s.addAPIRoute(router, http.MethodGet, base+"/{service}", operationPrefix+"Service", "Internal service metrics", "service", false, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handleMetricsService(chi.URLParam(r, "service")).ServeHTTP(w, r)
	}))
}

func (s *Server) handleMetricsService(service string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := ""
		switch service {
		case "prometheus":
			token = s.config.Metrics.Auth.Tokens.Prometheus
		case "grafana":
			token = s.config.Metrics.Auth.Tokens.Grafana
		case "loki":
			token = s.config.Metrics.Auth.Tokens.Loki
		default:
			http.NotFound(w, r)
			return
		}
		if !s.config.Metrics.Auth.AllowUnauthenticated {
			expected := []byte("Bearer " + token)
			if token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), expected) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="Metrics"`)
				writeRequestError(w, r, http.StatusUnauthorized)
				return
			}
		}
		if s.metrics != nil {
			if s.metrics.RemoteLogDroppedTotal != nil {
				s.metrics.RemoteLogDroppedTotal.Add(float64(s.logger.TakeRemoteDroppedEvents()))
			}
			s.metrics.UpdateSystemMetrics()
		}
		switch service {
		case "prometheus":
			registry := prometheus.NewRegistry()
			if s.metrics != nil {
				registry = s.metrics.Registry
			}
			promhttp.HandlerFor(registry, promhttp.HandlerOpts{}).ServeHTTP(w, r)
		case "grafana":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(grafanaMetricsDashboard())
		case "loki":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(s.lokiStreams())
		}
	})
}

func grafanaMetricsDashboard() map[string]any {
	metrics := []struct {
		title, query, panelType string
	}{
		{"Request rate", "sum(rate(caswhois_http_requests_total[5m]))", "timeseries"},
		{"HTTP errors", `sum(rate(caswhois_http_requests_total{status=~"5.."}[5m]))`, "timeseries"},
		{"HTTP latency p95", "histogram_quantile(0.95, sum by (le) (rate(caswhois_http_request_duration_seconds_bucket[5m])))", "timeseries"},
		{"Request and response sizes", "sum(rate(caswhois_http_request_size_bytes_sum[5m])) + sum(rate(caswhois_http_response_size_bytes_sum[5m]))", "timeseries"},
		{"Active requests", "caswhois_http_active_requests", "stat"},
		{"Database queries", "sum(rate(caswhois_db_queries_total[5m]))", "timeseries"},
		{"Database query latency p95", "histogram_quantile(0.95, sum by (le) (rate(caswhois_db_query_duration_seconds_bucket[5m])))", "timeseries"},
		{"Database connections", "caswhois_db_connections_open + caswhois_db_connections_in_use", "timeseries"},
		{"Database errors and lock waits", "sum(rate(caswhois_db_errors_total[5m])) + rate(caswhois_db_busy_total[5m])", "timeseries"},
		{"Database write wait p95", "histogram_quantile(0.95, rate(caswhois_db_write_wait_seconds_bucket[5m]))", "timeseries"},
		{"Cache hits", "sum by (cache) (rate(caswhois_cache_hits_total[5m]))", "timeseries"},
		{"Cache misses", "sum by (cache) (rate(caswhois_cache_misses_total[5m]))", "timeseries"},
		{"Cache size", "sum(caswhois_cache_size)", "gauge"},
		{"Cache evictions", "sum(rate(caswhois_cache_evictions_total[5m]))", "timeseries"},
		{"Scheduler task outcomes", "sum by (status) (rate(caswhois_scheduler_tasks_total[5m]))", "timeseries"},
		{"Scheduler failures", "sum by (error_type) (rate(caswhois_scheduler_task_failures_total[5m]))", "timeseries"},
		{"Scheduler task duration p95", "histogram_quantile(0.95, sum by (le) (rate(caswhois_scheduler_task_duration_seconds_bucket[5m])))", "timeseries"},
		{"Scheduler tasks running", "sum(caswhois_scheduler_tasks_running)", "stat"},
		{"Scheduler last run", "max(caswhois_scheduler_last_run_timestamp)", "timeseries"},
		{"Authentication attempts", "sum by (status) (rate(caswhois_auth_attempts_total[5m]))", "timeseries"},
		{"Active authentication sessions", "caswhois_auth_sessions_active", "stat"},
		{"Rate limit requests and blocks", "sum(rate(caswhois_ratelimit_requests_total[5m])) + sum(rate(caswhois_ratelimit_blocked_total[5m]))", "timeseries"},
		{"Blocked contact submissions", "sum(rate(caswhois_contact_blocked_total[5m]))", "timeseries"},
		{"System CPU", "caswhois_system_cpu_percent", "gauge"},
		{"System memory", "caswhois_system_memory_bytes", "gauge"},
		{"Runtime goroutines", "caswhois_system_goroutines", "timeseries"},
	}
	panels := make([]map[string]any, 0, len(metrics))
	for index, item := range metrics {
		panels = append(panels, map[string]any{
			"id": index + 1, "title": item.title, "type": item.panelType, "datasource": map[string]any{"type": "prometheus", "uid": "${datasource}"},
			"targets": []map[string]any{{"expr": item.query, "refId": "A"}}, "gridPos": map[string]int{"h": 8, "w": 12, "x": (index % 2) * 12, "y": (index / 2) * 8},
		})
	}
	return map[string]any{
		"__inputs":  []map[string]any{{"name": "DS_PROMETHEUS", "type": "datasource", "pluginId": "prometheus", "pluginName": "Prometheus"}},
		"dashboard": map[string]any{"id": nil, "uid": "whois-metrics", "title": "WHOIS Server Metrics", "schemaVersion": 42, "version": 1, "panels": panels, "templating": map[string]any{"list": []map[string]any{{"name": "datasource", "type": "datasource", "query": "prometheus", "current": map[string]any{"text": "Prometheus", "value": "${DS_PROMETHEUS}"}}}}},
		"overwrite": true,
	}
}

// handleSecurityTxt serves security.txt file (AI.md PART 14)
// REQUIRED: ALL projects MUST serve a valid security.txt file
func (s *Server) handleSecurityTxt(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	reportURL := s.config.Web.Security.ReportURL
	if reportURL == "" {
		reportURL = constants.RepoURL + "/security/advisories/new"
	}
	content := fmt.Sprintf("Contact: %s\n", reportURL)
	if reportURL := s.securityReportURL(r.Context(), r, now); reportURL != "" {
		content += fmt.Sprintf("Contact: %s\n", reportURL)
	}
	if contact := s.securityEmail(); contact != "" {
		content += "Contact: mailto:" + contact + "\n"
	}
	content += fmt.Sprintf("Policy: %s\nExpires: %s\nPreferred-Languages: en\n", s.BuildURL(r, "/server/security/policy"), s.securityExpires(now))

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, content)
}

// handleSitemap serves dynamically generated sitemap.xml (AI.md PART 16)
// REQUIRED: ALL projects MUST serve a dynamically generated sitemap
func (s *Server) handleSitemap(w http.ResponseWriter, r *http.Request) {
	pages := s.sitemapPages()
	maxURLs := s.sitemapMaxURLs()
	if len(pages) > maxURLs {
		count := (len(pages) + maxURLs - 1) / maxURLs
		var body strings.Builder
		body.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<sitemapindex xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n")
		for index := 1; index <= count; index++ {
			loc := s.BuildURL(r, fmt.Sprintf("/sitemap-%d.xml", index))
			var escaped strings.Builder
			_ = xml.EscapeText(&escaped, []byte(loc))
			fmt.Fprintf(&body, "  <sitemap><loc>%s</loc></sitemap>\n", escaped.String())
		}
		body.WriteString("</sitemapindex>\n")
		writeSitemapXML(w, body.String())
		return
	}
	writeSitemapXML(w, s.renderSitemapURLSet(r, pages))
}

type sitemapPage struct {
	path, frequency, priority string
}

func (s *Server) sitemapPages() []sitemapPage {
	pages := []sitemapPage{
		{path: "/", frequency: "daily", priority: "1.0"},
		{path: "/about", frequency: "weekly", priority: "0.8"},
		{path: "/docs", frequency: "weekly", priority: "0.8"},
		{path: "/server/docs/swagger", frequency: "weekly", priority: "0.7"},
		{path: "/server/docs/graphql", frequency: "weekly", priority: "0.7"},
		{path: "/server/privacy", frequency: "weekly", priority: "0.8"},
		{path: "/server/help", frequency: "weekly", priority: "0.8"},
		{path: "/server/terms", frequency: "weekly", priority: "0.8"},
		{path: "/server/dpo", frequency: "weekly", priority: "0.8"},
		{path: "/server/security", frequency: "weekly", priority: "0.8"},
		{path: "/server/security/policy", frequency: "weekly", priority: "0.8"},
	}
	for _, page := range s.registeredPages("help") {
		if page.Sitemap {
			pages = append(pages, sitemapPage{path: page.Path, frequency: "weekly", priority: "0.8"})
		}
	}
	filtered := make([]sitemapPage, 0, len(pages))
	seen := make(map[string]struct{}, len(pages))
	for _, page := range pages {
		if _, exists := seen[page.path]; exists || !s.robotsAllowsPath(page.path) {
			continue
		}
		seen[page.path] = struct{}{}
		filtered = append(filtered, page)
	}
	return filtered
}

func (s *Server) sitemapMaxURLs() int {
	maxURLs := s.config.SEO.Sitemap.MaxURLs
	if maxURLs < 1 || maxURLs > 50000 {
		return 50000
	}
	return maxURLs
}

func (s *Server) renderSitemapURLSet(r *http.Request, pages []sitemapPage) string {
	includeImages := s.config.SEO.Sitemap.IncludeImages && strings.TrimSpace(s.config.SEO.OGImage) != ""
	imageNamespace := ""
	if includeImages {
		imageNamespace = " xmlns:image=\"http://www.google.com/schemas/sitemap-image/1.1\""
	}
	var body strings.Builder
	body.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\"" + imageNamespace + ">\n")
	for _, page := range pages {
		var escapedURL strings.Builder
		_ = xml.EscapeText(&escapedURL, []byte(s.BuildURL(r, page.path)))
		fmt.Fprintf(&body, "  <url><loc>%s</loc>", escapedURL.String())
		if imageURL := s.sitemapImageURL(r); imageURL != "" {
			var escapedImage strings.Builder
			_ = xml.EscapeText(&escapedImage, []byte(imageURL))
			fmt.Fprintf(&body, "<image:image><image:loc>%s</image:loc></image:image>", escapedImage.String())
		}
		fmt.Fprintf(&body, "<changefreq>%s</changefreq><priority>%s</priority></url>\n", page.frequency, page.priority)
	}
	body.WriteString("</urlset>\n")
	return body.String()
}

func (s *Server) sitemapImageURL(r *http.Request) string {
	if !s.config.SEO.Sitemap.IncludeImages {
		return ""
	}
	image := strings.TrimSpace(s.config.SEO.OGImage)
	if image == "" {
		return ""
	}
	if strings.HasPrefix(image, "/") && !strings.HasPrefix(image, "//") {
		return s.BuildURL(r, image)
	}
	if strings.HasPrefix(strings.ToLower(image), "https://") {
		return image
	}
	return ""
}

func writeSitemapXML(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

func sitemapChildIndex(path string) (int, bool) {
	const prefix, suffix = "/sitemap-", ".xml"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return 0, false
	}
	number := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
	if number == "" || number[0] == '0' {
		return 0, false
	}
	for _, digit := range number {
		if digit < '0' || digit > '9' {
			return 0, false
		}
	}
	index, err := strconv.Atoi(number)
	return index, err == nil && index > 0
}

func (s *Server) handleSitemapChild(w http.ResponseWriter, r *http.Request) {
	index, ok := sitemapChildIndex(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	pages := s.sitemapPages()
	maxURLs := s.sitemapMaxURLs()
	if len(pages) <= maxURLs {
		http.NotFound(w, r)
		return
	}
	start := (index - 1) * maxURLs
	if start < 0 || start >= len(pages) {
		http.NotFound(w, r)
		return
	}
	end := min(start+maxURLs, len(pages))
	writeSitemapXML(w, s.renderSitemapURLSet(r, pages[start:end]))
}

// handleRobotsTxt serves robots.txt file (AI.md PART 14)
func (s *Server) handleRobotsTxt(w http.ResponseWriter, r *http.Request) {
	sitemapURL := s.BuildURL(r, "/sitemap.xml")
	var content strings.Builder
	content.WriteString("User-agent: *\n")
	for _, rule := range s.config.Web.Robots.Allow {
		if value := sanitizeRobotsPath(rule); value != "" {
			fmt.Fprintf(&content, "Allow: %s\n", value)
		}
	}
	for _, rule := range s.config.Web.Robots.Deny {
		if value := sanitizeRobotsPath(rule); value != "" {
			fmt.Fprintf(&content, "Disallow: %s\n", value)
		}
	}
	fmt.Fprintf(&content, "\nSitemap: %s\n", sitemapURL)

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, content.String())
}

func sanitizeRobotsPath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return ""
	}
	if !strings.HasPrefix(value, "/") {
		value = "/" + value
	}
	return value
}

func (s *Server) robotsAllowsPath(path string) bool {
	allowed := len(s.config.Web.Robots.Allow) == 0
	for _, rule := range s.config.Web.Robots.Allow {
		if robotsRuleMatches(sanitizeRobotsPath(rule), path) {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	for _, rule := range s.config.Web.Robots.Deny {
		if robotsRuleMatches(sanitizeRobotsPath(rule), path) {
			return false
		}
	}
	return true
}

func robotsRuleMatches(rule, requestPath string) bool {
	if rule == "" {
		return false
	}
	anchored := strings.HasSuffix(rule, "$")
	if anchored {
		rule = strings.TrimSuffix(rule, "$")
	}
	pattern := regexp.QuoteMeta(rule)
	pattern = strings.ReplaceAll(pattern, `\*`, `.*`)
	expression := "^" + pattern
	if anchored {
		expression += "$"
	}
	matched, err := regexp.MatchString(expression, requestPath)
	return err == nil && matched
}

// handleLLMsTxt serves llms.txt for AI agent discovery (AI.md PART 14).
// Required for ALL projects. Tells AI agents what the application does and
// what API endpoints are available.
func (s *Server) handleLLMsTxt(w http.ResponseWriter, r *http.Request) {
	// Security contact
	_, requestHost, _ := s.GetURLVars(r)
	securityContact := "security@" + requestHost
	if requestHost == "" {
		securityContact = "security@localhost"
	}

	// Rate limit info
	rateLimit := s.config.RateLimit.Read.Requests
	if rateLimit == 0 {
		rateLimit = 100
	}

	apiBase := s.config.APIBasePath()
	var endpoints strings.Builder
	for _, route := range s.apiRoutes() {
		if !route.Listed || route.Internal || route.Auth == "operator" || route.Auth == "service" || !strings.HasPrefix(route.Path, "/api/") {
			continue
		}
		fmt.Fprintf(&endpoints, "- %s %s — %s\n", route.Method, route.Path, route.Summary)
	}
	content := fmt.Sprintf(`# caswhois
> WHOIS lookup service with domain, IP, and ASN queries

## API
Base URL: %s
Authentication: Bearer token where an operation requires it
Rate limit: %d requests/minute

## Endpoints
%s
## Output formats
- JSON (Accept: application/json)
- Plain text (Accept: text/plain)

## Contact
API issues: %s
Security: %s
`, s.BuildURL(r, apiBase), rateLimit, endpoints.String(), securityContact, securityContact)

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, content)
}

// handleWellKnownNotFound returns 404 for unknown /.well-known/* entries.
// Per AI.md PART 14: unsupported well-known entries MUST return 404.
func (s *Server) handleWellKnownNotFound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = fmt.Fprint(w, "404 Not Found\n")
}

// wellKnownMethodCheck is middleware that enforces GET/HEAD only for /.well-known/*.
// Per AI.md PART 14: other methods MUST return 405 Method Not Allowed.
func wellKnownMethodCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = fmt.Fprint(w, "405 Method Not Allowed\n")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// parseDurationDefault parses a duration string (e.g. "30s", "2m") and returns
// fallback if the string is empty or invalid.
func parseDurationDefault(s string, fallback time.Duration) time.Duration {
	if s == "" {
		return fallback
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}
