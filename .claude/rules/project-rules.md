# Project Rules (PART 2, 3, 4)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Add generated attribution or co-author credits.
- Put runtime artifacts or secrets in the repository.

## CRITICAL - ALWAYS DO
- Follow license and attribution rules.
- Keep project structure and OS-specific paths consistent with the specification.
- Keep source and documentation within this repository.
- Keep root runtime data excluded from Docker context without excluding committed `docker/rootfs/` overlays; ignore generated `.ci-tmp/` files.
- Keep generated build, test, coverage, and runtime artifacts outside the checkout in the project-scoped temp root.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Where do implementation requirements live? | AI.md | PART 2-4 |
| Where does product intent live? | IDEA.md | PART 2-4 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Runtime data | Execution artifacts, not project source |
| Project root | Git top-level directory |

## QUICK REFERENCE
Keep source, docs, tests, and configuration in their prescribed project paths; do not commit runtime data. Keep Go source packages singular, OS service management in `src/svcmgr/`, and signal handling in `src/signal/`; IDEA.md holds product intent, and AI.md holds implementation rules.


AI.md sync: refreshed 2026-12-22; AI.md remains normative for complete requirements.

---
For complete details, see AI.md PART 2, 3, 4
