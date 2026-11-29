# API Reference

caswhois exposes a versioned REST API, an OpenAPI document, a GraphQL
endpoint, and an MCP endpoint. Public WHOIS lookups do not require a token.
Bulk lookup and server-operation routes require the operator bearer token from
`secrets.yml`; MCP accepts an owner token or the operator token.

## Base URL and authentication

The public service API base is `https://caswhois.apimgr.dev/api/v1`. For a
service you operate, replace that origin with your server's URL. The configured
API version is exposed by the server.

The server mounts API handlers from one route registry. OpenAPI JSON and
`/llms.txt` are generated from its public and authenticated entries; MCP tools
use the same definitions and apply the caller's token scope. Use the live
OpenAPI response for the exact operation list and request schemas.

```http
Authorization: Bearer <server-token>
```

Do not place a token in a URL or share it. The operator token is required for bulk lookup, scheduler operations, and backup operations. Anonymous requests to public lookup endpoints are rate limited.

## WHOIS lookups

| Method | Path | Access | Purpose |
|--------|------|--------|---------|
| GET | `https://caswhois.apimgr.dev/api/v1/whois/{query}` | Public | Detect and look up a domain, IP address, or ASN |
| GET | `https://caswhois.apimgr.dev/api/v1/whois/domain/{domain}` | Public | Domain lookup |
| GET | `https://caswhois.apimgr.dev/api/v1/whois/ip/{ip}` | Public | IPv4 or IPv6 lookup |
| GET | `https://caswhois.apimgr.dev/api/v1/whois/asn/{asn}` | Public | ASN lookup |
| GET | `https://caswhois.apimgr.dev/api/v1/whois/validate/{query}` | Public | Validate a query without looking it up |
| GET | `https://caswhois.apimgr.dev/api/v1/whois/search?owner={text}` | Public | Search the local registrant dataset |
| POST | `https://caswhois.apimgr.dev/api/v1/whois/bulk` | Operator | Look up a batch of queries |
| GET | `https://caswhois.apimgr.dev/api/v1/whois-servers` | Public | List known WHOIS servers |

Example:

```bash
curl -q -LSsf -H 'Accept: application/json' 'https://caswhois.apimgr.dev/api/v1/whois/example.com'
curl -q -LSsf -H 'Accept: application/json' 'https://caswhois.apimgr.dev/api/v1/whois/ip/2001:4860:4860::8888'
```

WHOIS retrieval prefers RDAP and falls back to WHOIS. Successful normalized records are retained in the local database. Upstream data is public registry data and may be incomplete or stale.

## Server endpoints

`GET https://caswhois.apimgr.dev/api/autodiscover` is a public, unversioned
discovery endpoint returning the standard `{"ok":true,"data":{...}}` envelope.
The data includes `name`, `version`, `api.current_version`, public `urls`,
exposed overlay addresses, and the operator-provisioned CLI versions and
minimum version. A request through Tor receives no public URL list.
For a self-hosted service, replace the official origin with your server's
public URL.

| Method | Path | Access | Purpose |
|--------|------|--------|---------|
| GET | `https://caswhois.apimgr.dev/api/v1/server/healthz` | Public | Health and build information |
| GET | `https://caswhois.apimgr.dev/api/v1/server/stats` | Public | Lookup and service statistics |
| GET | `https://caswhois.apimgr.dev/api/v1/server/schedulers` | Operator | Scheduler status |
| POST | `https://caswhois.apimgr.dev/api/v1/server/schedulers/run` | Operator | Trigger a scheduler task |
| GET | `https://caswhois.apimgr.dev/api/v1/server/backups` | Operator | Backup status |
| POST | `https://caswhois.apimgr.dev/api/v1/server/backups/run` | Operator | Trigger a backup |
| POST | `https://caswhois.apimgr.dev/api/v1/server/reports/csp` | Public | Receive legacy CSP reports (`application/csp-report`) |
| POST | `https://caswhois.apimgr.dev/api/v1/server/reports/nel` | Public | Receive NEL reports (`application/reports+json`) |
| POST | `https://caswhois.apimgr.dev/api/v1/server/reports/default` | Public | Receive modern browser reports (`application/reports+json`) |
| GET | `https://caswhois.apimgr.dev/api/v1/cli/binaries/{filename}` | Public by default | Download an operator-provisioned CLI update |
| POST | `https://caswhois.apimgr.dev/api/v1/server/mcp` | Owner or operator | MCP Streamable HTTP endpoint; aliases: `/api/mcp`, `/mcp` |
| GET | `https://caswhois.apimgr.dev/api/v1/server/about` | Public | About-page content |
| GET | `https://caswhois.apimgr.dev/api/v1/server/privacy` | Public | Privacy policy data |
| GET, POST | `https://caswhois.apimgr.dev/api/v1/server/contact` | Public | Contact form descriptors and two-step submission |
| GET | `https://caswhois.apimgr.dev/api/v1/server/help` | Public | Help content |
| GET | `https://caswhois.apimgr.dev/api/v1/server/help/mcp` | Public | MCP integration instructions and available tools |
| GET | `https://caswhois.apimgr.dev/api/v1/server/terms` | Public | Terms of service |
| GET | `https://caswhois.apimgr.dev/api/v1/server/dpo` | Public | Data protection contact |
| GET | `https://caswhois.apimgr.dev/api/v1/server/security` | Public | Security policy/contact data |
| GET | `https://caswhois.apimgr.dev/api/v1/server/security/policy` | Public | Security policy content |
| GET | `https://caswhois.apimgr.dev/api/v1/server/security/thanks` | Public | Disclosed-researcher acknowledgments |
| GET | `https://caswhois.apimgr.dev/api/v1/server/auth/check` | Bearer token | Validate a token and return its kind without returning or recording token use |
| GET | `https://caswhois.apimgr.dev/api/v1/server/preferences/tokens` | Owner | List tokens belonging to the bearer token's owner |
| POST | `https://caswhois.apimgr.dev/api/v1/server/preferences/tokens/primary` | Public or owner | Create a primary owner token |
| POST | `https://caswhois.apimgr.dev/api/v1/server/preferences/tokens/primary/reveal` | Owner | Reveal the primary token once |
| POST | `https://caswhois.apimgr.dev/api/v1/server/preferences/tokens/primary/rotate` | Owner | Rotate the primary token |
| DELETE | `https://caswhois.apimgr.dev/api/v1/server/preferences/tokens/primary` | Owner | Revoke the primary token and its owner |
| POST | `https://caswhois.apimgr.dev/api/v1/server/preferences/tokens` | Owner | Create a linked token |
| POST | `https://caswhois.apimgr.dev/api/v1/server/preferences/tokens/{id}/reveal` | Owner | Reveal a linked token once |
| POST | `https://caswhois.apimgr.dev/api/v1/server/preferences/tokens/{id}/rotate` | Owner | Rotate a linked token |
| PATCH | `https://caswhois.apimgr.dev/api/v1/server/preferences/tokens/{id}` | Owner | Rename a linked token or change its expiry |
| DELETE | `https://caswhois.apimgr.dev/api/v1/server/preferences/tokens/{id}` | Owner | Revoke a linked token |
| GET, POST | `https://caswhois.apimgr.dev/api/v1/server/preferences` | Public | Read or update this browser's appearance, language, consent, and privacy preferences |
| GET | `https://caswhois.apimgr.dev/api/v1/server/preferences/sync` | Public | Export the current appearance, language, and privacy preferences as a URL and code |
| GET | `https://caswhois.apimgr.dev/api/v1/server/preferences/sync/import` | Public | Apply preferences supplied as query values or a sync code |

Browser report routes accept only their specified media types. CSP reports use
`application/csp-report`; NEL and default-group reports use
`application/reports+json`. Valid or malformed reports receive an empty `204`
response when under the shared limits. Unsupported media types receive `415`,
and rate-limited requests receive an empty `429` response with `Retry-After`.

Linked-token creation accepts `scope: "read"` or `scope: "read-write"` and
defaults to `read-write`; token-list and creation responses include each
token's scope. Primary owner tokens and the configured operator token have
global scope. A read-scoped linked token cannot create, rotate, reveal, edit,
or revoke tokens and receives `403` with
`WWW-Authenticate: Bearer error="insufficient_scope"` on token-management
requests.

Preference updates accept JSON or form data. Only supported values are applied;
unknown or invalid values are returned in the `ignored` list. Updating a
preference requires the visitor to have granted preferences consent. Sync links contain the selected preferences and should be shared only with
the intended recipient.

The browser pages use unversioned paths such as
`https://caswhois.apimgr.dev/server/healthz` and
`https://caswhois.apimgr.dev/server/contact`; their API counterparts use the
versioned prefix shown in the table. `https://caswhois.apimgr.dev/api/healthz`
is a direct health alias. `https://caswhois.apimgr.dev/api/swagger` is an alias
for the OpenAPI document. GraphQL is available at
`https://caswhois.apimgr.dev/api/v1/server/graphql` and the
`https://caswhois.apimgr.dev/api/graphql` alias. The API response does not
honor cookies as credentials.

### Contact and security reports

`GET https://caswhois.apimgr.dev/api/v1/server/contact` returns the public form
description, available report types, a CAPTCHA descriptor, and a signed
`form_token`. Submit a report
with `step=submit` first; that response contains a review summary and a
single-use `review_token`, and does not deliver the report. Repeat the report
fields with `step=confirm`, the token, and `confirmed=true` to complete the
submission. Every submission needs a valid CAPTCHA at the first step.

Security submissions require a currently valid `security_id` supplied by
`/server/security` or `/.well-known/security.txt`. Their response includes a
tracking ID. When email is configured, the researcher receives a status link
at `/server/security/report/{tracking_id}?token={one-time-status-token}`. The
browser route exposes only the report's triage status, maintainer comment, and
expected disclosure date; it has no API mirror. Its query token is accepted
once per UTC day and expires 30 days after the report is closed.

## Model Context Protocol

MCP uses the same owner and operator bearer tokens as the REST API. Create a
linked owner token for each client at `/server/preferences/tokens`; token
management itself is never exposed as a tool. Each request is JSON-RPC 2.0
with `MCP-Protocol-Version: 2026-07-28` and a matching `Mcp-Method` header.
`tools/list` exposes the caller's available OpenAPI operations, and
`tools/call` dispatches through the matching API handler. The endpoint accepts
POST only, keeps no sessions, and validates browser `Origin` headers.

```bash
curl -q -LSsf -X POST https://caswhois.apimgr.dev/api/v1/server/mcp \
  -H "Authorization: Bearer $MCP_TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/list' \
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}'
```

Metrics are available when `server.metrics.enabled` is true. Prometheus is
served from `/server/metrics` and `/server/metrics/prometheus`; Grafana and Loki
use `/server/metrics/grafana` and `/server/metrics/loki`. The same handlers are
available under `/api/v1/server/metrics[/{service}]`, `/api/metrics[/{service}]`,
and the enabled root aliases `/metrics[/{service}]`. Each service has its own
Bearer token in `secrets.yml`; query-string tokens are rejected. The only
unauthenticated option is `server.metrics.auth.allow_unauthenticated: true`,
which is permitted only on a firewalled internal network. Rate-limit counters
use bounded `limit` and `status` labels; they never expose client IP addresses
or token values.

## Responses and limits

JSON responses use an `ok` boolean and a `data` or `error` member. Use the
HTTP status code as the primary success or failure signal. Requests are rate
limited by endpoint class; bulk operations also require operator
authentication. Add `.txt` to a versioned endpoint path or send
`Accept: text/plain` to request a plain-text response. JSON requests receive
the standard JSON error envelope; text requests receive localized plain-text
errors. Curl and
other non-interactive HTTP tools receive text by default; send
`Accept: application/json` to force JSON.

## Interactive documentation

- Swagger UI: `/server/docs/swagger`; its JavaScript and CSS assets are served locally, so the page does not depend on a third-party CDN
- OpenAPI JSON: `/api/v1/server/swagger` (also `/api/swagger`)
- GraphQL UI: `/server/docs/graphql`
- GraphQL POST: `/api/v1/server/graphql` (also `/api/graphql`)
- GraphQL query GET: the same endpoints with `query`, optional JSON `variables`, and `operationName` parameters; GET accepts queries only
- Optional security public key: `GET https://caswhois.apimgr.dev/.well-known/pgp-key.asc` (404 without a configured keypair)

## Command line client

The companion `caswhois-cli` client supports lookup and query validation. See
[CLI Reference](cli.md) for its commands and options. Anonymous owner tokens can
be created, listed, revealed, rotated, and revoked through the server-rendered
`/server/preferences/tokens` page or the corresponding authenticated API routes.
The MCP endpoint is documented at `/server/help/mcp` and supports public and
operator tools according to the supplied bearer token.
