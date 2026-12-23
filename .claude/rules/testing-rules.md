# Testing Rules (PART 28, 29, 30)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Claim checks that were not run.
- Skip documentation, translation, or accessibility requirements.

## CRITICAL - ALWAYS DO
- Use Docker-backed Makefile validation.
- Keep tests, docs, translations, and accessibility aligned with behavior.
- Report actual command output and limitations.
- Run browser E2E for frontend changes and the explicit Incus full-app tier when verifying the complete service lifecycle.
- Run the full test and quality gate after fixes; do not treat a compile-only check as behavioral coverage.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| When should tests run? | When requested or required by the active task | PART 28 |
| Where are supported locales defined? | Shared i18n registry and locale files | PART 30 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Locale | Supported language translation set |
| A11Y | Accessibility |

## QUICK REFERENCE
Validate the full user flow and every locale/page state; keep docs and translation contribution guidance current. VirtualBox guest tests require a cloud-init NoCloud seed ISO for SSH access, and skipped hypervisor coverage is not a passing test. Record Windows-only runtime validation as unfinished when no Windows guest is available.


AI.md sync: refreshed 2026-12-22; AI.md remains normative for complete requirements.
Exercise signed DNS INSERT and REMOVE requests from both BIND and certbot files, wrong-key rejection, unsigned updates, encrypted reload and rotation, unchanged source files, and Windows lifecycle runtime limits.

---
For complete details, see AI.md PART 28, 29, 30
