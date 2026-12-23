# API Rules (PART 13, 14, 15)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Change API contracts without updating specs/docs/tests.
- Expose protected operations without required authorization.

## CRITICAL - ALWAYS DO
- Keep health/version routes and API versioning consistent.
- Derive and document API routes from the authoritative API definition.
- Follow TLS and certificate requirements.
- Keep request and response models complete enough to describe path parameters and content-negotiated responses.
- Paginated list responses use `page`, `limit`, `total`, and `pages`; `per_page` and `total_pages` are not API fields.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What defines API operations? | The API specification | PART 14 |
| How are protected routes exposed? | Through required auth controls | PART 13-15 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| API version | Versioned public route contract |
| Health endpoint | Operational readiness/liveness response |

## QUICK REFERENCE
Update handler, schema, docs, and integration coverage together for every API change. Preserve complete canonical routes and use the shared HTML/text/JSON content-negotiation rules on frontend routes. Keep list query names and pagination response fields uniform unless a route specifies a stricter bound.


AI.md sync: refreshed 2026-12-22; AI.md remains normative for complete requirements.

---
For complete details, see AI.md PART 13, 14, 15
