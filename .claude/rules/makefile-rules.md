# Makefile Rules (PART 25)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Use Makefile targets as CI workflow definitions.

## CRITICAL - ALWAYS DO
- Keep local development targets aligned with project commands.
- Keep Docker-backed build and validation targets available.
- Ensure `make test` runs both the toolchain gate and the Docker-only basic binary tier.
- Keep one bounded container per Makefile validation phase and place caches and test artifacts under the project temp root.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Is Makefile local dev only? | Yes | PART 25 |
| What runs CI? | Provider workflow files | PART 25, 27 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Target | Named Makefile task |
| Container target | Task executed in Docker |

## QUICK REFERENCE
Use documented Makefile targets for local development and project validation. Construct the OCI image path from the stable internal name and lowercase it before tagging; keep CI provider workflows independent of Makefile targets.


AI.md sync: refreshed 2026-12-22; AI.md remains normative for complete requirements.

---
For complete details, see AI.md PART 25
