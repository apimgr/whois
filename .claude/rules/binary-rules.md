# Binary Rules (PART 7, 8, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Break documented CLI flags or output formats.
- Omit required language options from help.

## CRITICAL - ALWAYS DO
- Keep server and client CLI behavior aligned with spec.
- Document flags, defaults, and supported languages.
- Derive supported-language help output from the shared i18n registry.
- Count `server.retry` as retries after the first attempt; never retry a non-idempotent POST.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| How are binaries built? | Use the project build specification | PART 7, 8, 32 |
| Where are CLI contracts defined? | AI.md | PART 8, 32 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Server binary | Long-running WHOIS API/server executable |
| Client binary | WHOIS query CLI executable |

## QUICK REFERENCE
Keep flags, help, completions, and docs synchronized; use shared constants and i18n registry. PORT accepts one port or the documented HTTP/HTTPS pair; Windows and containers do not use PID files; `--status` reports local health without a release-service request. Exit `75` means a staged update is waiting for restart.


AI.md sync: refreshed 2026-12-22; AI.md remains normative for complete requirements.

---
For complete details, see AI.md PART 7, 8, 32
