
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
- [ ] Finish GraphQL compliance: execution now supports multiple root fields,
  and runtime introspection lists registered public reads with collision-safe
  field names. Registered reads now accept path and query arguments, which are
  exposed in introspection. The shared OpenAPI route contract now carries
  concrete response data schemas for health, about, privacy, contact, help,
  MCP help, terms, DPO, security, security policy/thanks, autodiscovery, stats,
  and WHOIS servers. Introspection derives nested object/list types and
  argument types from the OpenAPI schemas.
  The public contact read now has an OpenAPI-derived response contract and its
  `security_id` query argument is represented in the route schema. Argument
  parsing handles scalar, list, and object literals, and list query arguments
  use repeated parameters.
  Runtime selection projection now honors nested fields and aliases, including
  introspection selections. Any-valued OpenAPI properties still use the JSON
  scalar. The generated schema is committed at `src/graphql/schema.graphql`,
  embedded in the binary, and compared against the route-derived schema by the
  Makefile build/test target. A test also checks project GraphQL fields against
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
  are implemented. Enum/input-object variable types, variable-location
  compatibility, fragment type compatibility, introspection selection
  validation, and full GraphQL coercion rules remain unfinished.
- [ ] Complete OpenAPI route-snapshot compliance. `src/swagger/openapi.json` is
  now generated from the default route contract, embedded, and filtered against
  mounted public routes at startup. The generator compares a temp candidate
  with the snapshot from local build/test targets and direct provider, Docker,
  and Jenkins workflows. Still add the full optional-route superset with
  `x-mounted-when` conditions and derive the served document from those
  conditions. The registry/OpenAPI comparison checks missing and extra
  operations. IDEA.md inventories the three project pages, and their drift
  test compares the inventory, project page registry, and mounted router. A
  template inventory parser now compares declared route rows with mounted
  routes and checks the `/api/{api_version}/server/*` prefix coverage. It does
  not yet implement the full AI.md parsing rules or compare template rows
  directly with OpenAPI. A direct snapshot audit found missing template
  operations including the GraphQL/MCP/Swagger aliases and versioned transport
  routes; confirm each route class and include every required operation in the
  generated and served OpenAPI documents. These checks remain unfinished.
