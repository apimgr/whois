
# AI.md history alignment

Implement the applicable requirements introduced by recent AI.md template
syncs. Generic account, organization-admin, passkey, and cluster features remain
out of scope because IDEA.md excludes them.

- [x] Align runtime URL host selection with the trusted proxy, validated Host,
  DOMAIN, hostname, and public-address fallback contract.
- [x] Expose per-source skipped-entry counts and identify the matching source
  in request-block decisions.
- [x] Add asynchronous Loki and syslog sinks with bounded queues, retries,
  secret redaction, per-sink debug opt-in, drop metrics, and TLS file backup.
  The configured audit filename is used for its integrity anchor.
- [x] Deliver security-report webhooks as summaries only and set `notified`
  when a notification transport accepts the handoff.
- [x] Align the owner-token restore field and cookie-only preferences
  controls, consent gate, sync behavior, and reset action with the current
  contract. Status output and content negotiation are aligned.
- [x] Read toast timing from the toast region and match its accessible region
  label and role to the current template contract.
- [x] Keep dual-port HTTPS redirects at `308`, resolve redirects only to a
  validated configured host/FQDN, and pass ACME, loopback, and configured Tor or
  I2P requests through on HTTP without overlay HSTS or CSP HTTPS upgrades.
  Emit `upgrade-insecure-requests` only for effective HTTPS, using TLS or a
  trusted proxy's HTTPS scheme.
- [x] Render the contact honeypot far outside the viewport and assert its
  `aria-hidden`, label, non-tabbable, enabled, and no-other-tabbable-descendant
  contract against the rendered contact form. The browser layout test now
  requires `/server/contact` in the scanned page set; its axe-core run excludes
  only Swagger UI, so the honeypot remains in the scan.
- [x] Keep offline public-page copies separated by opaque theme, language, and
  consent variants; exclude visitor-specific cookies and pages, send the page
  variant to the service worker, and delete stored copies when a response is
  private or redirects.
- [x] Render the Simple Analytics no-script pixel after the toast region and
  dialogs, before page scripts, and gate both tracking forms on analytics
  consent and non-overlay requests. Allow its script origin in CSP only when
  Simple Analytics is configured.
- [x] Apply the latest accessibility, configuration, route-negotiation, and
  page-chrome requirements from AI.md history commit `4e6c26c0d706`: recover
  from invalid server configuration, localize the installed-app update prompt,
  use `.site-main` on every public main landmark, treat an empty User-Agent as
  the browser default, and document CLI commands as the screen-reader path.
- [x] Implement the database anomaly signals clarified in AI.md history
  commit `e2a6b29558f7`: SQLite typed result-code classification only,
  scheduled integrity and foreign-key checks, post-migration schema comparison,
  and a latched maintenance state; libSQL has no message-based error-code
  classification.
- [x] Replace logical sizing properties in shipped CSS with the permitted
  physical `width`/`height` forms from AI.md history commit `dd9ea48d9826`.
- [x] Finish GraphQL compliance: execution now supports multiple root fields,
  and runtime introspection lists registered public reads with collision-safe
  field names. Registered reads now accept path and query arguments, which are
  exposed in introspection. The shared OpenAPI route contract now carries
  concrete response data schemas for health, about, privacy, contact, help,
  MCP help, terms, DPO, security, security policy/thanks, autodiscovery, stats,
  and WHOIS servers. Introspection derives nested object/list types and
  argument types from the OpenAPI schemas.
  The contact read has an OpenAPI-derived response contract and its
  `security_id` query argument is represented in the route schema, but the
  stateful form-value read is excluded from GraphQL. OpenAPI
  `additionalProperties` maps become sorted GraphQL `{key, value}` entry lists,
  and map response values are converted to that shape at runtime. Argument
  parsing handles scalar, list, and object literals, and list query arguments
  use repeated parameters.
  Runtime selection projection now honors nested fields and aliases, including
  introspection selections. MCP help input-schema and annotation maps now have
  typed value schemas; the generated GraphQL schema has no `value: JSON` fields.
  Arbitrary Any-valued properties may still use the JSON scalar where the API
  contract has no more specific shape. OpenAPI JSON document routes, preference
  cookie writes and personalized reads are excluded from GraphQL fields;
  redirect-only routes with a documented 3xx success status are excluded as
  well. The stateful contact read and duplicate operation-derived health field
  are absent from the generated Query type. The generated schema is
  committed at `src/graphql/schema.graphql`,
  embedded in the binary, and compared against the route-derived schema by the
  Makefile build/test target. It was regenerated after adding the API-root,
  homepage, public OpenAPI reads, typed MCP schemas and route exclusions via
  `make update-graphql-schema`. A test
  also checks project GraphQL fields against
  IDEA.md. The comparison now also runs before direct provider builds and tests,
  Docker image builds, and Jenkins builds. Field-level `@skip` and `@include`
  directives honor literal and variable conditions. Named and inline fragment
  selections now expand recursively, including skip/include directives on
  spreads, and cycles or unknown fragment names fail. `operationName` selects
  among multiple query operations; ambiguous or missing selections fail. Full
  field, argument, scalar input, required-argument, and object/scalar selection
  validation now follows the generated introspection schema. Variable
  declaration, duplicate declaration, undefined usage, unused declaration, and
  undeclared supplied-variable checks are implemented. Scalar/list variable
  type checks, required-variable checks, and scalar/list default application
  are implemented. Introspection validates standard type metadata fields,
  nested type references, and the `includeDeprecated` argument on fields, enum
  values, and input fields. Introspection includes its standard schema, type,
  enum, and built-in directive definitions. Direct variable-location
  compatibility for supported field and built-in directive arguments is
  implemented. Named and inline fragment conditions are checked against their
  enclosing object type. Int inputs enforce the signed 32-bit range, and ID
  inputs reject fractional numbers. HTTP JSON variable decoding and numeric
  literals preserve integer-versus-fraction syntax, so an integral-looking
  decimal token cannot pass as an Int or numeric ID. Enum/input-object variable
  types and interface/union fragment overlap do not apply to this schema: its
  query arguments are String or Int, and its result types are concrete objects,
  lists, or scalars. The schema snapshot, route-derived schema, and IDEA.md
  inventory checks cover the current public API contract.
  `__type(name:)` looks up generated named types, built-in scalars, and
  introspection types. Selection validation
  checks the supported `__schema` and `__type` fields and mixed
  introspection/data root fields.
- [x] Apply the applicable libSQL URL/token handling, first-run-only `DATABASE_URL` seeding, invalid-database-URL maintenance path, fail-closed operator-token/secrets handling, localized page/email/CLI/TUI timestamps, and contact-form POST/redirect/GET success handling from AI.md history commit `ee742ab72935`. Account, passkey, working-copy, and per-user timezone requirements remain outside IDEA.md scope.
- [ ] Validate the staged server-update lifecycle on Windows, especially SCM restart timing, the one-use pending-record ACL rewrite, and recovery after the running image is renamed aside. A Windows SCM dispatcher now starts the server through `svc.Run`, forwards stop and shutdown as context cancellation, and waits for graceful server shutdown. The updater includes staged verification, failed-version suppression, readiness/finalization/rollback state, failure and rollback audit events, and configured update notifications. Windows behavior has only had static review in this environment.
- [ ] Resolve the server test suite's `RATE_LIMITED` responses in middleware and the MCP health-tool dispatch. The focused run still returns a rate-limit error from `TestMCPRequiresBearerAndFiltersOperatorTools` after the test fixture limits were raised and the MCP request IP was isolated.
- [ ] Resolve the existing `tests/incus.sh` script-lint findings: prefix `cleanup`, `iexec`, `remote`, `wait_boot`, `run_mode`, and `run_mode_list` with `__`, and pass `--` to the `grep` pattern invocation.
- [x] Complete OpenAPI route-snapshot compliance. `src/swagger/openapi.json` is
  now generated from the full route registry, embedded, and filtered to
  mounted non-internal, non-service routes at startup, independently of the
  discovery listing flag. API-root, homepage, GraphQL, MCP, and Swagger route
  contracts are included, and `/mcp` is supported as a root OpenAPI path. The
  CLI binary download is represented as `application/octet-stream` with the
  OpenAPI binary schema, is excluded from GraphQL and MCP, and runtime OpenAPI
  security follows the route's current public/operator auth setting. The
  generator compares a temp candidate with the snapshot from local build/test
  targets and direct provider, Docker, and Jenkins workflows. The snapshot was
  regenerated through `make update-openapi-schema`. Recursive Go schema types
  now terminate as unconstrained object schemas instead of overflowing. Still
  add the full
  optional-route superset with `x-mounted-when` conditions if an optional
  public API operation is added. Current conditional mounts are internal
  metrics/debug routes or frontend aliases, which are excluded from OpenAPI.
  The registry/OpenAPI comparison checks missing and extra operations.
  IDEA.md inventories the three project pages, and their drift test compares
  the inventory, project page registry, and mounted router. The template
  inventory test now compares API rows against the router, route registry, and
  runtime OpenAPI, and checks `/api/{api_version}/server/*` coverage. Its
  Markdown table parser now splits on unescaped pipes while preserving pipes
  inside matching backtick code spans and ignores both backtick and tilde code
  fences. It filters debug, metrics, and root health aliases using their
  configured mount conditions. The parser still
  accepts only the documented HTTP methods and treats `ALL` only as a `/*`
  prefix. Explicit `when `setting.path` is true` descriptions now use a
  generic mounted-state map, with tests for enabled and disabled conditions.
  Optional section headings now pass their declared condition to route rows.
  Leading `{base}` paths now expand across the configured enabled scope bases;
  a test covers multiple scopes and the no-enabled-scope case. This project has
  no user/org route scopes or optional public API operations in IDEA.md, so
  those conditional routes are not present in this snapshot. The
  compatibility-path exclusion likewise has no project-defined route to
  exclude.
