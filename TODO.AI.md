
# AI.md history alignment

Implement the applicable requirements introduced by recent AI.md template
syncs. Generic account, organization-admin, passkey, and cluster features remain
out of scope because IDEA.md excludes them.

- [ ] Align runtime URL host selection with the trusted proxy, validated Host,
  DOMAIN, hostname, and public-address fallback contract.
- [ ] Implement the configured IP/domain blocklist sources, parsing formats,
  safe-network exclusions, atomic updates, freshness, and request matching.
- [ ] Use the configured audit filename for its integrity anchor and enforce
  per-sink opt-in for remote debug log delivery.
- [ ] Complete security-report summary webhook delivery and make `notified`
  reflect the documented transport handoff rules.
- [ ] Review frontend/API content negotiation, status behavior, and remaining
  token-field and preferences contracts against the current spec.
