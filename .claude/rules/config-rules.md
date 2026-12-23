# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Hard-code deployment-specific secrets or paths.
- Overwrite operator configuration during defaults generation.

## CRITICAL - ALWAYS DO
- Preserve existing configuration.
- Load `server.yml`, then sorted `server.d/*.yml` overrides, then `secrets.yml` credentials.
- Use init-only environment variables as first-run seeds; apply documented runtime variables on every start.
- Validate configuration and use documented defaults.
- Keep modes and server configuration behavior consistent across loaders.
- Resolve mode in this order: CLI `--mode`, `MODE`, `server.mode`, then `production`.
- Resolve debug in this order: explicit CLI `--debug`, non-empty `DEBUG` (true or false), debug mode default, then false. Never persist the per-run debug flag in `server.yml`.
- Use `SafePath` for identifier paths, `SafeResourcePath` for relative files, and `SafeDirPath` for directory overrides.
- Migrate the legacy shared `server.security.webhook_secret` to every IDEA.md-declared provider secret that lacks one, then remove the legacy key from its source after backing it up.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Should defaults overwrite existing files? | No | PART 5, 12 |
| Where are config defaults specified? | AI.md and IDEA.md | PART 5, 6, 12 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Hot reload | Reload configuration without process restart where specified |
| Secret | Sensitive configuration value |

## QUICK REFERENCE
Trace defaults, file generation, loading, migration, and runtime use together. Migrate `yaml.d/` to `server.d/`, preserve drop-ins and operator edits, keep credentials in `secrets.yml`, validate `default_language` against enabled locales, and never log secret values during migration.


AI.md sync: refreshed 2026-12-22; AI.md remains normative for complete requirements.
When `server.ssl.letsencrypt.dns_credentials.DNSUPDATE_TSIG_FILE` is set, read only that path before privilege drop; import BIND or certbot RFC 2136 values at config load, encrypt credential values in `secrets.yml`, and retain the path in `server.yml`.

---
For complete details, see AI.md PART 5, 6, 12
