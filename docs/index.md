# caswhois

**WHOIS lookup service — query domains, IP addresses, and ASNs. File-only configuration, no admin web UI, token auth.**

## Features

- ✅ Server-side WHOIS queries (domain, IP, ASN)
- ✅ Built-in scheduler (no external cron needed)
- ✅ GeoIP integration (MaxMind GeoLite2)
- ✅ Prometheus metrics at the configured metrics endpoint
- ✅ Backup and restore with configurable encryption
- ✅ Self-updating via GitHub releases
- ✅ Service management (systemd, launchd, OpenRC, runit, s6, Windows SCM)
- ✅ Optional Tor v3 hidden service
- ✅ Optional I2P eepsite via i2pd or an external SAM bridge
- ✅ First-run configuration and generated operator credentials

## Browser interface

The home page (`/`), lookup form (`/whois`), and owner search (`/whois/search`)
are server rendered. Public information pages include `/server/about` (also
`/about`), `/server/docs` (also `/docs`), `/server/privacy`, `/server/help`,
`/server/help/mcp`, `/server/terms`, `/server/dpo`, and `/server/healthz`.
Security pages are `/server/security`, `/server/security/policy`,
`/server/security/thanks`, and the one-time report status route
`/server/security/report/{tracking_id}`. The noindex `/server/contact` form is
reached from the security page and supports abuse, DMCA, privacy, and security
reports. Interactive API documentation is available at `/server/docs/swagger`
and `/server/docs/graphql`. The public `/server/preferences` hub provides
appearance, language, consent, and privacy controls, with token management at
`/server/preferences/tokens` and preference synchronization under
`/server/preferences/sync`. There is no account login or admin settings panel;
operator settings remain in `server.yml` and optional `server.d/` drop-ins,
with credentials in `secrets.yml`.

## Quick Start

```bash
# Download latest release
wget https://github.com/apimgr/whois/releases/latest/download/caswhois-linux-amd64

# Make executable
chmod +x caswhois-linux-amd64

# Run server
./caswhois-linux-amd64
```

Use the listener address and port printed at startup to access the web interface.

## Documentation

- [Installation](installation.md)
- [Configuration](configuration.md)
- [CLI Reference](cli.md)
- [API Reference](api.md)
- [Security](security.md)
- [Integrations](integrations.md)
- [Development](development.md)
- [Translating](translating.md)

## License

MIT License - see [LICENSE.md](https://github.com/apimgr/whois/blob/main/LICENSE.md) for details.
