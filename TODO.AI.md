# AI.md history alignment

Implement the applicable requirements introduced by recent AI.md template
syncs. Generic account, organization-admin, passkey, and cluster features remain
out of scope because IDEA.md excludes them.

- [ ] Validate the staged server-update lifecycle on Windows, especially SCM restart timing, the one-use pending-record ACL rewrite, and recovery after the running image is renamed aside. A Windows SCM dispatcher now starts the server through `svc.Run`, forwards stop and shutdown as context cancellation, and waits for graceful server shutdown. The updater includes staged verification, failed-version suppression, readiness/finalization/rollback state, failure and rollback audit events, and configured update notifications. Windows behavior has only had static review in this environment.
- [ ] Prefix the remaining pre-existing helper functions in `tests/incus.sh` (`fail`, `pass`, `check`, `check_not`, `wait_for`, `port`, `api`, `healthz`, `healthz_up`, `overlay`, `svc_pid`, `svc_identity`, `svc_stopped`, `check_json`, and `check_text`) with `__`.
- [ ] Resolve the pre-existing AI template route inventory failures before the full test gate can pass. The failing test reports missing token preference routes (`POST /server/preferences/tokens/{token_id}/reveal`, `/rotate`, `/update`, `/revoke`; `POST` and `PATCH /api/v1/server/preferences/tokens/{token_id}`; and `DELETE /api/v1/server/preferences/tokens/{token_id}`) and `GET /api/v1/server/healthz.txt`. The Part 6 `POST /debug/pprof/symbol` route is implemented in this change; these other routes are defined outside the requested Parts 0–6 scope.
