# Changelog

## 0.1.0
- Initial mock-backed dashboard and API, SQLite service catalog, HTTP health probes, Docker discovery adapter, NPM stub, containerized deployment, and tests.
- Verified local Docker Desktop build and Compose startup; added URL validation and project pytest configuration.
- Verified service data survives a Compose container restart and confirmed the app has no Docker socket mount.
- Added MOCK/REAL Docker adapter, GET-only container/detail/network discovery, secret-safe details, and reconnecting Docker Events SSE.
- Added local Socket Proxy and disposable test fixture Compose profiles; real proxy outage/recovery and lifecycle event integration checks pass.
- Added NPM mock/real API adapter, in-memory token expiry and 401 reauthentication, safe certificate filtering, API error handling, reverse-proxy UI filters, and SQLite manual links.
- Added NPM adapter/auth/correlation unit tests and opt-in real NPM GET-only integration test (not run; no real NPM connection was authorized).
- Earlier NPM iteration verification: 21 passed / 5 skipped in standard pytest, 4 passed in Docker integration tests. NPM real integration remains unrun.

## Unreleased — Service Graph
- Added `GraphService` over the existing Docker and NPM adapters with stable node IDs, normalized relationship types, safe metadata, independent source status, and deterministic evidence/confidence rules.
- Added graph detail/filter APIs and SQLite-backed manual relationship CRUD with allowed-type validation, duplicate prevention, source-outage snapshots, and no Docker/NPM writes.
- Added responsive interactive Service Graph page with search, filters, zoom/pan, node/edge selection, neighbor navigation, confidence evidence, and manual relationship controls.
- Added unit/API tests and an opt-in real local Docker Compose graph + SQLite restart persistence integration test. Current verification: 29 passed / 6 skipped in standard suite; 5 passed in Docker Desktop integration suite. NPM data is mock-only; no real NPM was contacted.

## Unreleased — Architecture Hardening
- Added stable `DOCKER_ENGINE_ID` identity with engine-scoped host/container/network node IDs and a compatibility migration for legacy single-engine manual relationship snapshots.
- Added persisted `evidence_source=operator_assertion` for manual edges and distinct purple dashed UI treatment. The manual form no longer offers `confirmed`, while the existing manual relationship API shape stays compatible.
- Made certificate expiry classification accept an injectable clock and added coverage for missing, invalid, naive, aware, expired, near-term, and >30-day dates.
- Added state reconciliation for graph refresh: preserve selection/filter/viewport, update reappearing records, label source outages, and clear records removed from available sources.
- Added deterministic graph construction/SVG markup checks for 20, 100, 300, and 1,000 nodes using existing Python and Node runtimes; no dependency or port changes. Verification: 37 passed / 6 skipped in pytest, 5 passed in Node frontend tests, 5 passed in local Docker integration. Synthetic timings and their scope are recorded in README.md and ARCHITECTURE.md.

## Unreleased — AdGuard Home
- Added mock/real AdGuard adapter using Basic Auth and official rewrite list/add/update/delete endpoints only; credentials remain server-side and mutations validate current upstream state.
- Added stable domain+answer IDs, A/AAAA/CNAME validation, optional enabled compatibility, SQLite ownership for app-created rewrites, unmanaged-record confirmations, and duplicate/conflict handling.
- Added Dashboard DNS Rewrite table, create/edit/delete flow, error feedback, exact Service Catalog/NPM links, and graph nodes/edges for DNS, bounded CNAME chains, exact IP evidence and partial-source outages.
- Added adapter, auth, malformed response, timeout, CRUD, ownership, duplicate, secret-redaction and graph tests. Initial integration verification: 46 passed / 7 skipped in the main suite, 5 passed in the local Docker integration suite, and 5 passed in Node frontend tests. No real AdGuard Home, NPM, or TrueNAS was contacted; real AdGuard integration remains opt-in.

## Unreleased — AdGuard Hardening
- Serialized full DNS rewrite mutation critical sections with a process-local `RLock`, while leaving GET requests independent.
- Disabled HTTP redirects so Basic Auth is never sent to same-host, cross-host, or scheme-changing redirect targets.
- Reconciled ambiguous mutation results with a fresh list read and no blind write retry; ownership changes now wait for verified upstream state.
- Expanded DNS name/IP boundary coverage, upstream status/error sanitation, concurrent duplicate-create coverage, and frontend ownership/error assertions.
- Multi-process serialization remains unsupported; real AdGuard/NPM integration remains opt-in and was not run.
- Hardening verification: 65 passed / 7 skipped in the full Python suite, 5 passed in Docker integration, 8 passed in Node frontend suites; inline JavaScript syntax and `git diff --check` passed.

## Unreleased — Service Lifecycle Management design
- Added `LIFECYCLE_DESIGN.md` describing preview-before-apply workflow, operation/step state model, API contracts, ownership semantics, safe persistence, failure reconciliation, recovery, and staged acceptance gates.
- Updated architecture and roadmap to record current prerequisites and strict initial scope: Service Catalog and policy-approved AdGuard DNS only; Docker and NPM remain read-only.
- Design-only change. No lifecycle runtime code, database schema, endpoints, Docker/NPM/AdGuard connections, or external mutations were added or run.

## Unreleased — Lifecycle Foundation
- Added sequential SQLite migrations (`schema_migrations` and `user_version`) with transactional rollback, a pre-migration backup for existing databases, foreign-key enforcement, and preservation of existing catalog, graph, NPM-link, and AdGuard ownership tables.
- Added typed lifecycle preview/operation/step/actor/ownership models, state transition checks, operation/step/audit tables, idempotency-key uniqueness, atomic leases, fencing, recovery of expired work, and quarantine of unknown outcomes without automatic retry.
- Added safe snapshot/error-code validation and local operator identity. Compose now binds the app to loopback and cross-origin state-changing browser requests are rejected.
- Foundation only: no Preview/Apply endpoints, lifecycle action runner, or real AdGuard/NPM/Docker mutation was added. Remote authentication is required before remote exposure or Apply.


## Unreleased — Lifecycle Foundation audit
- Added schema v3 with per-target pre-migration backups, backup integrity/version checks, migration-history validation, stale temp-backup recovery, and safe preservation of malformed Graph snapshots.
- Bound idempotency to a canonical request fingerprint, hashed keys in SQLite, and kept operation+step+audit creation atomic.
- Bound step leases to current operation versions and unexpired leases; stale workers cannot finish, release, or finalize operations. Added explicit read-only unknown reconciliation and stricter terminal-state checks.
- Made audit rows append-only and tightened recursive safe-field handling, actor/worker identity validation, URL credential stripping/rejection, and secret-key filtering.
- Added regression coverage and documented confirmed findings in `LIFECYCLE_AUDIT.md`. No Preview/Apply endpoint or external action was added.

## Unreleased — Lifecycle Foundation final review
- Existing per-version migration backups are checked against a canonical logical fingerprint of the current source DB; changed source contents stop migration without deleting or overwriting the old backup.
- Tightened safe serialization across allowed string fields: non-HTTP(S) URL schemes and inline Basic/Bearer/API key/refresh token patterns are rejected, HTTP(S) query/fragment data is stripped, and arbitrary `result` bodies are no longer allowlisted.
- Added fixed-clock lease regressions for worker death before step claim, operation/step lease expiry in either order, and stale finish/release rejection. Expired running work remains unknown and is never retried.
- Documented that recovery is claim-triggered and an expired applying operation may remain visible until a future claimant/reaper; no worker was added.
