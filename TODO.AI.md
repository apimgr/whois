# AI.md history alignment

Implement the applicable requirements introduced by recent AI.md template
syncs. Generic account, organization-admin, passkey, and cluster features remain
out of scope because IDEA.md excludes them.

- [ ] Validate the staged server-update lifecycle on Windows, especially SCM restart timing, the one-use pending-record ACL rewrite, and recovery after the running image is renamed aside. A Windows SCM dispatcher now starts the server through `svc.Run`, forwards stop and shutdown as context cancellation, and waits for graceful server shutdown. The updater includes staged verification, failed-version suppression, readiness/finalization/rollback state, failure and rollback audit events, and configured update notifications. Windows behavior has only had static review in this environment.
- [ ] Implement PostgreSQL, MySQL/MariaDB, and MSSQL drivers and port runtime SQL, schema migration, seed, backup, and restore behavior across all five database dialects required by AI.md PART 10; then update IDEA.md, README.md, configuration docs, and CI integration coverage to describe verified support.
