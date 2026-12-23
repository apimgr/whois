# Service Rules (PART 23, 24)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Perform privileged actions without validation or least privilege.
- Report service management success before confirming the operation.

## CRITICAL - ALWAYS DO
- Follow privilege escalation safeguards.
- Support required service managers and lifecycle commands.
- On Windows, let the elevated updater supervise candidate readiness and rollback; the service only consumes its one-shot markers.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| How should privilege be granted? | Only for the narrow required operation | PART 23 |
| Which managers are supported? | Those enumerated in AI.md | PART 24 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Service manager | OS facility controlling daemon lifecycle |
| Privileged action | Operation requiring elevated permissions |

## QUICK REFERENCE
Validate command arguments, permissions, exit status, and service state. Keep OS lifecycle code in `src/svcmgr/`, signals in `src/signal/`, skip PID-file handling on Windows and in containers, and wait for SCM state transitions before reporting success.


AI.md sync: refreshed 2026-12-22; AI.md remains normative for complete requirements.
Read and parse the configured DNS TSIG file once as root before dropping privileges, keep values in memory until config step 13, and never modify or copy the file.

---
For complete details, see AI.md PART 23, 24
