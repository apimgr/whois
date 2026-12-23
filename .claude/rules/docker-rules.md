# Docker Rules (PART 26)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Run project builds on the host when Docker-backed targets are required.
- Include secrets in image layers.

## CRITICAL - ALWAYS DO
- Keep Docker images reproducible, minimal, and aligned with supported platforms.
- Follow runtime user, health, and entrypoint requirements.
- Use the maintained Go toolchain image and disable VCS stamping in Docker builds.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| How should project validation run? | Docker-backed Makefile target | PART 26, 28 |
| Should secrets be baked into images? | No | PART 26 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Image | Built container artifact |
| Runtime artifact | Container data created while running |

## QUICK REFERENCE
Review build context, stages, platforms, runtime permissions, health checks, and cleanup. Lowercase registry repository paths; keep runtime data and test artifacts in project-scoped temporary storage and never bake credentials into an image layer.


AI.md sync: refreshed 2026-12-22; AI.md remains normative for complete requirements.

---
For complete details, see AI.md PART 26
