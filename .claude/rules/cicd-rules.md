# CI/CD Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Run workflows for markdown-only changes where path filters are required.
- Trigger stable Docker releases from unprefixed version tags.

## CRITICAL - ALWAYS DO
- Apply provider-specific triggers and skip conventions.
- Keep release tag patterns limited to documented stable/beta forms.
- Filter markdown-only branch events where the provider supports path filters; keep tag and scheduled runs unaffected.
- Keep CI permissions least-privilege and pin third-party actions to full immutable commit SHAs.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Which stable Docker tags are valid? | v* | PART 27 |
| How are markdown-only commits handled? | Provider-specific skip/path filters | PART 27 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| CI | Continuous integration workflow |
| Beta tag | Tag matching the documented beta pattern |

## QUICK REFERENCE
Check provider workflows, branch/PR filters, release tags, permissions, secrets, and validation jobs. Keep OCI image paths lowercase and retain the version annotation on each pinned action's uses line. Verify post-push CI and resolve failures before reporting completion.


AI.md sync: refreshed 2026-12-22; AI.md remains normative for complete requirements.

---
For complete details, see AI.md PART 27
