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
Update handler, schema, docs, and integration coverage together for every API change. Preserve complete canonical routes and use the shared HTML/text/JSON content-negotiation rules on frontend routes.

---
For complete details, see AI.md PART 13, 14, 15
