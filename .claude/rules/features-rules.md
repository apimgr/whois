# Features Rules (PART 17-22)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Leave a feature partially implemented or disconnected from configuration.
- Add undocumented side effects to scheduled or maintenance actions.

## CRITICAL - ALWAYS DO
- Implement each feature as specified, including configuration, UI/API, docs, and tests.
- Preserve scheduler, GeoIP, metrics, backup, and update safety requirements.
- Keep privacy and terms pages synchronized with consent, retention, TLS, and localized operator content.
- For update failures, preserve the required audit ordering, one-use recovery markers, and readiness deadline before notifying the operator.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What is the feature source of truth? | AI.md and IDEA.md | PART 17-22 |
| How are scheduled tasks run? | Through the defined scheduler controls | PART 18 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Scheduler task | Registered background operation |
| Backup | Recoverable copy of configured application data |

## QUICK REFERENCE
Check each feature end-to-end: defaults → configuration → service → route/page → docs → tests. Keep security-report notification status tied to successful transport handoff, remote debug forwarding disabled by default, and update rollback notices one-use.


AI.md sync: refreshed 2026-12-22; AI.md remains normative for complete requirements.
DNS-01 RFC 2136 key-file import must apply at startup, preserve explicit nameserver settings, encrypt changed credential values, and emit one value-free `config.updated` event for changed keys.

---
For complete details, see AI.md PART 17-22
