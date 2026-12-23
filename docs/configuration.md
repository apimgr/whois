# Configuration

caswhois reads configuration from its configured config directory. `server.yml`
is the base file, optional `server.d/*.yml` and `*.yaml` files override it in
filename order, and credentials live in `secrets.yml`. The first run creates
only `server.yml` and `secrets.yml`; other settings use built-in defaults.
Generated application secrets are stored in the database's `app_secrets` table.

## Configuration precedence

Command-line flags override every-start environment variables, which override
the merged files and built-in defaults. File precedence is built-in defaults,
`server.yml`, `server.d/` files in byte-wise filename order, then
`secrets.yml`. `MODE`, `DEBUG`, `PORT`, `LISTEN`, `CONFIG_DIR`, `DATA_DIR`,
`LOG_DIR`, `BACKUP_DIR`, `DATABASE_DIR`, `CACHE_DIR`, `PID_FILE`, `DOMAIN`,
`TZ`, `NO_COLOR`, `TERM`, `CASWHOIS_OUTPUT_COLOR`, and
`CASWHOIS_OUTPUT_EMOJI` are read at every start. `APPLICATION_NAME`,
`APPLICATION_TAGLINE`, `DATABASE_DRIVER`, `DATABASE_URL`, `CACHE_URL`,
`I2P_ENABLED`, and `SMTP_*` variables seed configuration only on first run;
later changes are ignored and must be made in the files. `DOMAIN` is a
comma-separated list of public hostnames used when generating public URLs;
when unset, system hostname detection can use `HOSTNAME` as a fallback.
`XDG_CONFIG_HOME` changes the
non-root Linux config-directory base. `NO_COLOR` disables color and emoji;
`TERM=dumb` disables them except that `--color=on` may enable ANSI color.
`output.color` and `output.emoji` configure terminal output when those gates
allow it. Service-manager variables are used only for runtime detection.
There is no general `CASWHOIS_` prefix for every setting. Boolean
values include `true`/`false`, `yes`/`no`, `1`/`0`, and `on`/`off` where
boolean parsing is used.

```bash
caswhois --help
caswhois --config /path/to/config --port 64580
```

Invalid values are replaced with defaults and logged with their file and key.
Malformed YAML uses the last successfully parsed version for that file (or
built-in defaults when there is no prior version). Unknown keys in modeled
sections are warned about and skipped. Safe settings can be hot reloaded;
listener, database, TLS, daemon, PID-file, and Tor settings require a restart.

Settings can be stored in `server.yml` or a `server.d/` drop-in. Drop-ins
override the base file key by key; maps merge recursively and lists replace
whole lists. Existing `yaml.d/` directories are renamed to `server.d/` once
when possible. If both directories exist, `server.d/` wins and `yaml.d/` is
ignored with a warning. The server preserves each setting in its source file;
operator-set credentials are moved to `secrets.yml` after a byte-for-byte
backup of the source.

## Main settings

The configuration loader merges `server.yml`, `server.d/*.yml`, and
`secrets.yml`. This is the complete supported settings index, including
nested fields; fields described as secret are accepted only in `secrets.yml`.
Defaults are supplied by the program and may be runtime-resolved from the
operating system, container mode, or available services.

### Server settings (`server.yml` or `server.d/*.yml`)

| YAML path | Settings and purpose |
|---------|---------------------|
| `server` (`server.yml`) | `port`, `address`, `mode` (`production`, `development`, or `debug`), `fqdn`, `daemonize`, `pidfile`, `api_version`, and `baseurl`. `debug` is a per-run flag controlled by `--debug` or `DEBUG`, not stored in `server.yml`. `port` may contain both HTTP and HTTPS ports; a zero/empty first-run port is selected and persisted. |
| `server.user`, `server.group`, `config.dir`, `data.dir`, `log.dir`, `cache.dir`, `backup.dir` (`server.yml`) | Optional service identity and directory overrides. Empty paths use the platform-specific locations; user/group apply to supported bare-host service installs. CLI and environment directory overrides take precedence. Service installation prepares these directories for the service account, and uninstall removes them. |
| `db` | `driver` (`sqlite`, `libsql`/`turso`, `postgres`/`pgsql`/`postgresql`, `mysql`/`mariadb`, or `mssql`), `url`, `host`, `port`, `name`, `username`, `password` (credential), `sslmode`, `ssl_ca`, `ssl_cert`, `ssl_key`, `token` (credential), and `dir`. A URL selects the driver; otherwise SQLite is used unless remote fields are configured. |
| `cache` | `type` (`none`, `memory`, `valkey`, or `redis`), `url`, `host`, `port`, `username`, `password` (credential), `db`, `tls`, `tls_skip_verify`, `tls_ca`, `tls_cert`, `tls_key`, `pool_size`, `min_idle`, `timeout`, `prefix`, `ttl`. URL takes precedence over individual connection fields. Referenced TLS files are stored in `{config_dir}/ssl/` and are included in backups. |
| `ssl` | `enabled`, `domain`, `email`, `challenge` (`http-01`, `tls-alpn-01`, or `dns-01`), `min_version`, `staging`, and `dns_provider`. `letsencrypt.dns_credentials` holds ACME DNS provider credentials. |
| `proxy` | `additional`: trusted IP addresses, CIDRs, or DNS names allowed to supply forwarded client/protocol headers. |

For RFC 2136 DNS-01, set `DNSUPDATE_TSIG_FILE` in the
`ssl.letsencrypt.dns_credentials` map. Relative paths are resolved under
`{config_dir}/ssl/`; absolute paths are used as written. At startup the server
reads a BIND `tsig-keygen` file or certbot `dns-rfc2136` credentials file once,
imports its values into the encrypted DNS credential settings, and leaves the
source file unchanged. File changes take effect on the next start. A missing,
unreadable, or invalid file is logged and the existing settings remain active.
When TSIG key and secret are set without an algorithm, RFC 2136 uses
`hmac-sha256.`; MD5 is unsupported.

### Application settings (`server.yml` or `server.d/*.yml`)

| YAML path | Settings and purpose |
|---------|---------------------|
| `security` (`server.yml` or a drop-in) | `reports.retention_days`; `encryption_key` and `encryption_key_version` are credentials/state stored in `secrets.yml`, not in a configuration file. |
| `branding` (`server.yml` or a drop-in) | `title`, `tagline`, `description`, `theme`, `accent_color`, `logo`, `favicon`; `content.header`; `content.about`, `.privacy`, `.terms`, `.footer` each accept `format` and `body`. `web.ui.theme` and `web.ui.accent` are the shared UI overrides. |
| `seo` (`server.yml` or a drop-in) | `keywords`, `author`, `og_image`, `twitter_handle`, `title_separator`, `meta_tags`, `canonical`, `noindex`; `sitemap.max_urls` (default 50,000) and `sitemap.include_images` control sitemap splitting and primary-image entries. |
| `page` (`server.yml` or a drop-in) | `help.content` and `help.mcp`; `contact.enabled`, `contact.captcha`, `contact.antispam.*`, `contact.captcha_site_key`, `contact.success_message`. About, privacy, and terms page content belongs to `branding.content`. `captcha_secret_key` is a credential stored in `secrets.yml`. Antispam fields are `honeypot`, `min_fill_seconds`, `max_age_seconds`, `per_ip`, `per_email`, `global`, `window`, `max_links`, `reject_markup`, `blocked_words`, and `blocked_email_domains`. |
| `contact` (`server.yml` or a drop-in) | `admin`, `security`, `abuse`, and `general` each have `email` and `webhooks`; webhook destinations are `telegram`, `discord`, `slack`, `mattermost`, `pushover`, `gotify`, and `generic`. `dpo.name` and `dpo.email` supply the public DPO page. Contact destinations and webhook URLs are private configuration. |
| `privacy` (`server.yml` or a drop-in) | `data.sold`, `data.stored_on_server`, `data.sharing[]` (`condition`, `when`, `data`); `retention.period`, `retention.export_available`, `retention.deletion_available`; `consent.show_until_acknowledged`, `default_enabled`, `message`, `message_if_sold`, `policy.text`, `policy.url`, `buttons.decline`, `buttons.accept`, `position`, `show_preferences`, `preferences_text`; `cookies.essential`, `.preferences`, `.analytics` each have `enabled` and `description`, and analytics also has `description_suffix_not_sold` and `description_suffix_sold`; `third_party.services[]` has `name`, `purpose`, `data_sent`, and `policy_url`. Built-in privacy statements are project content, not config. `compliance.enabled` is stored in the privacy area and requires encrypted backups. |
| `tracking` (`server.yml` or a drop-in) | `type` (`umami`, `simple`, `cloudflare`, or empty), `id`, and `url` configure optional site analytics. |
| `data` (`server.yml` or a drop-in) | `dir` sets the data root; `cve.source` and secret `cve.api_key` configure NVD updates; `trivy.enabled` and `trivy.source` configure the optional Trivy database. |
| `url_detection` (`server.yml` or a drop-in) | `learning`, `min_samples` (1–1000), `sample_window` (1 minute–24 hours), `log_changes`, and `live_reload` control trusted-proxy domain learning. |
| `debug` (`server.yml` or a drop-in) | `pprof`, `log_queries`, `log_cache`, `log_bodies`, `max_body_log_size`, `block_profile_rate`, `mutex_profile_fraction`, and `runtime_endpoints` control diagnostics while debug mode is active. |
| `third_party.maps` (`server.yml` or a drop-in) | `enabled` defaults to false; `provider` is `openstreetmap` or `custom`, with `tile_url`, `attribution`, `proxy`, and `geocoder_url` settings. |
| `web.headers.nel` (`server.yml` or a drop-in) | `enabled`, `max_age_seconds`, `include_subdomains`, and `sample_rate` configure Network Error Logging response headers. Defaults are enabled, 2,592,000 seconds, include subdomains, and sample rate `1.0`; reporting headers are emitted only when `server.fqdn` is set. |
| `web.robots` (`server.yml` or a drop-in) | `allow[]` and `deny[]` generate the public crawler rules. Sitemap generation uses the same rules after excluding non-public and API routes. |
| `web.csrf` (`server.yml` or a drop-in) | `enabled`, `token_length`, `cookie_name`, `header_name`, `secure` (`auto`, `true`, or `false`), and `exempt_paths`. CSRF is enabled by default for browser forms. |
| `web.cors` (`server.yml` or a drop-in) | `*` allows all origins; `fqdn`, `remote`, explicit origins, or a comma-separated mix creates an allow-list. Empty disables CORS headers. List policies also include `DOMAIN` and trusted-proxy-learned origins, and allow credentials only for exact origin matches. |
| `compression` (`server.yml` or a drop-in) | `enabled`, `level` (1–9), and MIME `types` control HTTP response compression. |
| `healthz` (`server.yml` or a drop-in) | `root.enabled` controls the optional `/healthz` alias; `/server/healthz` remains available. |
| `i18n` (`server.yml` or a drop-in) | `default_language` and `available_languages`; supported languages must include the required locale set and the default must be enabled. |
| `web.security` (`server.yml` or a drop-in) | `report_url`, `expires`, and Markdown `policy` control the public vulnerability reporting links and policy. |
| `web.footer` (`server.yml` or a drop-in) | `custom_html`: empty uses the standard footer, whitespace disables the optional branding row, and non-empty content is sanitized before rendering. |
| `web.announcements` (`server.yml` or a drop-in) | `enabled` and `messages[]`; each message has `id`, `type`, `title`, `message`, `start`, `end`, and `dismissible`. Times are ISO 8601; an empty bound is unbounded. |
| `limit` (`server.yml` or a drop-in) | `read`, `write`, `health`, `strict`, and `auth_failures` each have `requests` and `window`; `global_burst` sets the per-client aggregate ceiling. Limits are always active. |
| `token` (`server.yml` or a drop-in) | `max_linked`, `cookie_max_age`, and `idle_purge_days` set owner-token limits and lifecycle. |
| `geoip` (`server.yml` or a drop-in) | `deny_countries`, `allow_countries`, `unknown_behavior`, `tor_behavior`, `content_restrictions`, and `presets` configure GeoIP policy. Database availability and location are managed by the service. |
| `limit` (`server.yml` or a drop-in) | `max_body_size`, `max_active_requests`, `read_timeout`, `write_timeout`, and `idle_timeout` set request and connection limits alongside the endpoint rate classes above. |
| `reverse_whois` (`server.yml` or a drop-in) | `provider` (`securitytrails`, `whoxy`, `viewdns`, or empty; default empty), `api_key` (credential, stored in `secrets.yml`), and `max_results` (default `100`). Local records are searched before an optional provider; this section is project-specific and defined in IDEA.md. |
| `metrics` (`server.yml` or a drop-in) | `enabled`, `root.enabled`, `allow_unauthenticated`, per-service `prometheus.token` and `grafana.token`, and `loki.*` configure metrics and Loki. The Prometheus, Grafana, and Loki pull tokens are generated into `secrets.yml`; Loki push credentials are operator-set secrets. Authentication is required by default. |
| `log` (`server.yml` or a drop-in) | `level`, `access.type`, `access.file`, `access.custom`, `rotate`, `keep`, `compress`, and per-kind log settings. Log kinds use `type` and `file`; Loki delivery is configured under `metrics.loki`, and syslog under `log.syslog`. Credentials are stored in `secrets.yml`. |
| `notify` (`server.yml` or a drop-in) | `webui.position`, `.duration`, and `.warning_duration` configure toast behavior. Email settings use `smtp_host`, `smtp_port`, `smtp_username`, `smtp_password`, `smtp_tls`, `from_name`, and `from_email`; `smtp_password` is stored in `secrets.yml`. Notification event switches use the canonical `notify.email.events_*` keys. |
| `scheduler` (`server.yml` or a drop-in) | `timezone`, `catch_up_window`, `max_retries`, `retry_delay`, `backoff`, and `tasks.<task-id>`. Each task override has only `enabled`, `schedule`, `retry_on_fail`, `retry_delay`, and `timeout`. |
| `cli.binary_download` (`server.yml` or a drop-in) | Top-level `cli.binary_download.dir` selects the operator-provisioned CLI release directory (default `{data_dir}/cli`); `require_auth` optionally requires the operator bearer token. Top-level `update.cli_min_version` can require a minimum CLI version. |
| `backup` (`server.yml` or a drop-in) | `dir` and `retention.max_backups`, `keep_weekly`, `keep_monthly`, `keep_yearly`, `max_total_size`. The size cap accepts a percentage or absolute size and overrides count limits. Set the separate archive password at `backup.encryption.password` in `secrets.yml`; it is encrypted at rest. |
| `maintenance` (`server.yml` or a drop-in) | `self_healing.retry_interval`, `.max_attempts`; `cleanup.disk_threshold`, `.log_retention_days`, `.backup_keep_count`; `notify.on_enter`, `.on_exit`. Self-healing is always enabled; a zero attempt cap means retry indefinitely. |
| `update` (`server.yml` or a drop-in) | `branch` (`stable`, `beta`, or `devel`); `daily`, `rolling`, `dev`, and `development` are accepted aliases for `devel`. Also configures `auto_install`, `defer_days` (0–365), and `cli_min_version`. Automatic installation is off by default. |
| `tor` (`tor.yml`) | `binary`, `expose`, `use_network`, `allow_user_preference`, `max_circuits`, `startup_timeout`, `circuit_timeout`, `bootstrap_timeout`, `safe_logging`, `max_streams_per_circuit`, `close_circuit_on_stream_limit`, `bandwidth_rate`, `bandwidth_burst`, `max_monthly_bandwidth`, `num_intro_points`, `virtual_port`, and `contact_email`. The onion address is runtime state from Tor's `HiddenServiceDir` hostname file; it is not a setting to place in `server.yml`. |
| `i2p` (`i2p.yml`) | `enabled`, `expose`, `binary`, `sam_address`, `virtual_port`, `inbound_length`, `outbound_length`, `inbound_quantity`, `outbound_quantity`, `signature_type`, and `bootstrap_timeout`. I2P is opt-in outside application containers. |

### Credentials (`secrets.yml`)

The operator token is `server.token`. Database/cache/SMTP credentials,
reverse-WHOIS keys, DNS provider credentials, CAPTCHA secret, and the encryption
key are stored here when configured. The file is mode `0600`; do not include
its values in logs, screenshots, or source control. A credential may be supplied
through `server.yml` or a drop-in as a one-time handoff; startup moves it to
`secrets.yml` after backing up the source, and it must not remain there at rest.

| Section | Purpose |
|---------|---------|
| `server` | Listener, paths, API version, branding, and operator contacts |
| `db` | SQLite or remote libSQL, PostgreSQL, MySQL/MariaDB, or MSSQL connection |
| `cache` | In-memory cache or configured Valkey/Redis backend |
| `limit` | Always-on read, write, health, strict-action, failed-authentication, and global burst limits; only the thresholds are configurable |
| `geoip` | GeoIP database location and enabled datasets |
| `metrics` | Metrics routes, per-service credentials, and the firewalled unauthenticated option |
| `backup` | Backup location, encryption, and retention |
| `scheduler` | Built-in scheduled tasks and timezone |
| `ssl` | TLS certificates and Let's Encrypt settings |
| `tor` | Tor hidden service and outbound-network settings |
| `i2p` | Optional SAMv3 eepsite, listener, and address publication settings |
| `contact.dpo` | Optional public DPO name and email |
| `web.security` | Repository vulnerability-report URL, optional policy override, and security.txt expiry |
| `web.footer` | Shared footer customization |
| `web.announcements` | Optional scheduled site banners |

Rate limiting is always on. `read`, `write`, and `health` define their own
request counts and window lengths; `strict` applies to sensitive owner-token
actions; `auth_failures` sets the invalid-credential lockout; `global_burst`
caps total requests per client IP. Hot counters are buffered in memory and
flushed to SQLite in bounded batches; Redis/Valkey is used for request rate
limiting when selected. If the active store is unavailable, the server logs
one warning and uses in-process counters until restart. There is no
enable/disable switch.
When Prometheus metrics are enabled, `ratelimit_requests_total` and
`ratelimit_blocked_total` report decisions using bounded limit-class labels;
client IPs, owner IDs, and token values are never metric labels.

Configuration is file based. There is no admin settings panel or runtime configuration API. To configure a public privacy contact, set `contact.dpo.name` and `contact.dpo.email`; the DPO page falls back to `contact.general.email` and never exposes the admin address.

I2P is seeded from `I2P_ENABLED` only on first run; afterward configure `i2p.enabled` in a file or use the `--i2p` flag. It defaults off on local machines and on in application containers. The server prefers its own dedicated `i2pd` process, then falls back to the SAM bridge at `127.0.0.1:7656`. I2P settings hot-reload by closing and restarting the eepsite with the new settings. The persistent destination key is stored under `{data_dir}/i2p/site/`; the generated `.b32.i2p` hostname remains stable across restarts. Set `i2p.expose: true` to include that address in autodiscovery and the public help/footer.

Use `contact.security.email` for the optional security-reporting email address. `web.security.report_url` defaults to the repository's private vulnerability reporting page; `web.security.policy` is an optional Markdown override. The generated `/.well-known/security.txt` also publishes the security policy URL and expiry date.

## Database

SQLite is the default local database. Remote libSQL/Turso, PostgreSQL, MySQL/MariaDB, and MSSQL are supported. Configure `db.url` with a driver URL or native connection string, or configure `db.driver`, `db.host`, `db.port`, `db.name`, `db.username`, `db.password`, and `db.sslmode` separately. `DATABASE_URL` and `DB_*` are first-run inputs; saved settings take precedence on later starts. Passwords and tokens are stored in `secrets.yml`. TLS CA and client certificate files use paths under `config_dir/ssl`. Schema creation and additive updates run automatically at startup. Remote tables and indexes use the `srv_` prefix.

## Secrets and backups

Keep `secrets.yml` and `server.yml` readable only by the service operator.
Never commit configuration containing secrets. Set
`backup.encryption.password` in `secrets.yml` to encrypt scheduled and
manual backups. The value is encrypted at rest with the installation
encryption key. When it is unset, backups are unencrypted and the CLI warns;
compliance mode refuses to create them. Restore prompts for the archive
password in an interactive terminal and requires typing `RESTORE` to confirm.
With no archive argument, restore selects the newest full backup by its UTC
filename date.

Operator restore limits are configured in `server.restore`:

| Setting | Default | Purpose |
|---------|---------|---------|
| `max_archive_size` | `20GB` | Maximum compressed archive size |
| `max_expanded_size` | `50GB` | Maximum combined expanded size |
| `max_files` | `1000000` | Maximum archive entries |
| `max_path_length` | `4096` | Maximum entry path length in bytes |

Generated installation and encryption secrets are rotated with the
`--maintenance 'secret rotate …'` commands. Previous signing material remains
valid for seven days; previous encryption material is retained for 30 days
while database values are re-encrypted.

## Paths

Default paths depend on operating system and whether the process runs as root or as a user. The `--config`, `--data`, `--cache`, `--log`, and `--backup` options can override the corresponding locations. In application containers, defaults are `/config/caswhois`, `/data/caswhois`, `/cache/caswhois`, `/data/log/caswhois`, `/data/backups/caswhois`, and `/data/db/sqlite` for config, data, cache, logs, backups, and SQLite respectively. Docker volumes are mounted at `/config`, `/data`, and `/cache`.

## Reloading

The server watches configuration for supported hot-reloadable settings. Settings requiring restart are identified in the server output. Restart the service after changing listener, database, TLS, or other startup-only values.

See [CLI Reference](cli.md) for command-line options and [Installation](installation.md) for service setup.
