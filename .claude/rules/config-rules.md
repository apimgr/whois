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
- Use `server.i18n.available_languages` for the enabled locale list.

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
Trace defaults, file generation, loading, migration, and runtime use together. Migrate `yaml.d/` to `server.d/`, preserve drop-ins and operator edits, keep credentials in `secrets.yml`, and validate `default_language` against enabled locales.

---
For complete details, see AI.md PART 5, 6, 12
