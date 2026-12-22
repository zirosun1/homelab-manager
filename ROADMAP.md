# Roadmap

1. Complete local Docker read-only discovery through Socket Proxy — implemented and verified (containers/detail, networks, SSE events, outage recovery).
2. NPM read-only API adapter, token expiry/relogin, cert expiry, host filters, and evidence-based/manual correlation — implemented and mock/unit tested. Run against an explicitly authorized test NPM instance before calling it operationally verified.
3. Add integration handling for NPM 2FA if needed; current adapter safely reports 2FA as unsupported.
4. Add health history and configurable LAN/Tailscale/external service URLs.
5. Review TrueNAS deployment/backup/restore after real NPM validation. No NAS or real NPM was contacted during this work.

6. Service Graph — implemented: typed normalized graph, evidence/confidence-based Docker/NPM/catalog construction, partial-source reporting, graph filters/API, interactive SVG UI, and persistent manual relationships. Run the new graph unit/API tests plus the opt-in Compose Docker integration checks; real NPM graph data remains mock-only until an authorized disposable NPM test environment is available.
7. Consider a virtualized/canvas graph renderer if real deployments exceed the SVG layout's practical node count; add configurable host identities and user-managed service dependency edges.

8. Architecture hardening — added stable `DOCKER_ENGINE_ID` namespacing (default `local`) and legacy manual-link ID migration; marked manual evidence as operator assertion and styled it separately; made certificate expiry testable with a fixed UTC clock; preserved UI state across polling and added synthetic 20/100/300/1000 graph checks. No additional Docker Engine or NPM endpoint was configured.
9. Revisit the SVG renderer only if measured browser paint/interaction becomes slow at real inventory scale. Candidate: Cytoscape.js Canvas/WebGL; evaluate keyboard navigation/accessibility and bundle cost before migration.
10. AdGuard Home rewrite integration — mock and real adapter/API implemented against the official rewrite schema, with SQLite ownership, unmanaged-record confirmation, Dashboard and graph correlation. Run only mock tests here; a disposable real AdGuard instance is still required for operational validation. No NPM, TrueNAS, or AdGuard instance was contacted.
11. AdGuard reliability hardening — process-local mutation serialization, redirects disabled, timeout reconciliation without blind retries, ownership consistency and DNS boundary tests added. The lock is per process; multi-worker/replica write coordination remains future work. Real AdGuard test remains opt-in and unrun.

12. Service Lifecycle Management — design completed in `LIFECYCLE_DESIGN.md`; implementation is not started. Next: add versioned SQLite migrations and authenticated operator identity, then pure preview planning, durable operation/step journal, idempotent API, and recovery/reconciliation tests. First write scope is Service Catalog and explicitly owned AdGuard rewrites only. Docker stays read-only through Socket Proxy; NPM stays read-only. Do not enable Apply until unknown outcomes, crash recovery, ownership and multi-worker claims are tested.

13. Lifecycle Foundation — implemented: sequential transactional schema migrations with backup/version table, typed operation/step/actor/ownership models, state validation, durable SQLite operation journal, idempotency constraints, operation and step leases/fencing, unknown-outcome quarantine, sanitized audit events, and a loopback-only trusted-operator boundary. Preview/Apply routes and all lifecycle external actions remain unimplemented. Remote authentication/CSRF/session management is a prerequisite before remote exposure or Apply.
