# Backend Rules (PART 9, 10, 11, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Leak secrets or sensitive query data in logs.
- Ignore cache, database, security, or overlay-network requirements.

## CRITICAL - ALWAYS DO
- Handle errors explicitly and cache only as specified.
- Apply security controls and structured logging.
- Implement required Tor behavior and specified I2P defaults.
- Persist non-secret server state in the `server_state` table; never put it in configuration or schema-version rows.
- Use SHA-256 for Gravatar identifiers; the only legacy SHA-1/MD5 exception is operator-selected DNS TSIG for peers with no newer algorithm.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Is Tor support optional? | No, follow PART 31.1 | PART 31 |
| Is I2P always enabled? | Follow environment-specific opt-in/default rules | PART 31.2 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| WHOIS query | A domain, IP, or ASN lookup request |
| Operator token | Credential authorizing protected operations |

## QUICK REFERENCE
Trace request validation, rate/security controls, cache/database access, and response handling. Use the configured default language after unsupported negotiation; keep remote debug forwarding opt-in per sink, audit anchors aligned to the configured filename, and every secret migration value out of logs.


AI.md sync: refreshed 2026-12-22; AI.md remains normative for complete requirements.
For RFC 2136 DNS-01 credentials, support BIND `tsig-keygen` and certbot files, default key-plus-secret credentials to SHA-256, reject MD5, never pass the file path to lego, and scope provider environment variables to construction.

---
For complete details, see AI.md PART 9, 10, 11, 31
