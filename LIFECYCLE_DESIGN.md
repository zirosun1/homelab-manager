# Service Lifecycle Management — Design & Architecture

Status: design plus foundation. The SQLite schema, typed models, journal, audit events, and lease primitives are implemented. Lifecycle Preview/Apply endpoints, planner, and all resource operations remain unimplemented.

## Goals and boundaries

Service Lifecycle Management (SLM) will coordinate the creation of a Service Catalog entry and, when explicitly supported, its DNS rewrite and evidence-backed Graph relationships. It must expose a reviewable plan before any change, execute only after explicit confirmation, and preserve a durable record when a step fails or its outcome is uncertain.

The initial design does not manage Docker containers or NPM resources. Docker remains discovery-only through the existing Socket Proxy (`POST=0`); NPM remains read-only (apart from Homelab Manager's local SQLite association endpoint). Existing discovered containers, networks, DNS records, and proxy hosts are not owned by the application merely because they correlate with a catalog service.

No rollback is assumed. A DNS rewrite may be removed only when ownership is proven by the existing AdGuard ownership record and the operation policy authorizes it. A failed operation is not an instruction to delete successful earlier resources.

## Existing architecture and gaps

The app is a FastAPI monolith with adapters in `app/*_adapter.py`, GraphService in `app/graph_service.py`, a static browser client in `app/static/index.html`, and SQLite access in `app/main.py`. The versioned migration runner and durable operation journal/lease foundation now exist. There is no authenticated-user model, lifecycle action dispatcher, persisted health history, or network-aware set of service URLs.

The Service Catalog uses integer IDs and currently stores one URL and an optional container string. Health checks are synchronous, on-demand HTTP requests with a three-second timeout; they return results but do not persist history. NPM's `npm_service_links` are local associations, not NPM ownership. AdGuard rewrites created by this app are tracked in `adguard_managed_rewrites`; that is the current ownership evidence. Graph manual relationships are operator assertions and are not lifecycle ownership.

The versioned migration runner, operation persistence and lease primitives now exist. The current identity is a single trusted local operator, not an authenticated multi-user principal. Apply remains disabled because there is no planner, action executor, or proven multi-process recovery. The journal's SQLite `BEGIN IMMEDIATE` claims are serialized across connections on the same local database, but this was tested with independent connections in one process, not separate Uvicorn processes. AdGuard's current process-local `RLock` does not coordinate app workers or replicas; the deployment remains one Uvicorn worker and one app replica. There is no lease heartbeat/reaper worker yet; expired work is converted to unknown when a worker next attempts a claim.

## Workflow

```mermaid
flowchart TD
  UI[Lifecycle UI] -->|POST preview: service draft + requested capabilities| API[FastAPI lifecycle API]
  API --> Planner[Lifecycle planner / policy checks]
  Planner --> Catalog[(SQLite Service Catalog)]
  Planner --> Docker[Existing read-only Docker adapter]
  Planner --> NPM[Existing read-only NPM adapter]
  Planner --> AG[Existing AdGuard adapter]
  Planner --> Health[Configured HTTP health probes]
  Planner --> Preview[Immutable preview snapshot + digest]
  Preview -->|operator reviews and confirms exact digest| API
  API -->|persist operation + steps before effects| DB[(SQLite operation journal)]
  DB --> Executor[Lifecycle executor / recovery worker]
  Executor --> Catalog
  Executor -->|only supported DNS actions| AG
  Executor -->|read only| Docker
  Executor -->|read only| NPM
  Executor -->|verify desired state| Health
  Executor -->|record outcomes and evidence| DB
  DB -->|poll operation status / step results| UI
```

1. **Draft**: operator enters service details and selects requested capabilities (catalog, DNS, checks). No inferred ownership is treated as permission.
2. **Preview**: planner reads current sources independently, validates inputs, resolves existing catalog/DNS collisions, reports exact proposed effects, unsupported actions, ownership and uncertainty. It performs no mutation.
3. **Review**: UI displays the plan, the source evidence and each skipped/blocked step. The preview has a short expiry and digest over the normalized draft, policy version, preconditions, and planned steps.
4. **Apply**: a separately authorized request references the preview ID and digest plus an idempotency key. The server rechecks preconditions before the first effect. A stale preview returns `409 stale_preview`; no partial execution begins.
5. **Execute and verify**: persist operation and all planned steps before effects. Run one ordered step at a time. Re-read the target before each external write and verify afterward. Persist each outcome before advancing.
6. **Recover**: after restart, inspect running/unknown steps and reconcile with read-only state. Never replay a write merely because its response was lost. Resume only after state checks and explicit operator action where the result remains ambiguous.

## Resources and ownership

The graph remains the shared inventory view, not the ownership database. Lifecycle may add operation provenance to graph relationships, but must not convert an operator assertion into technical evidence.

| Resource | Existing source | Initial lifecycle policy | Ownership meaning |
|---|---|---|---|
| Service | SQLite `services` | Create/update catalog entry after confirmed Apply | Managed by HM only if operation created/updated it under policy; distinguish pre-existing entries |
| Docker container | Read-only Docker adapter | Discover and correlate only; no create/start/stop/update | Existing and discovered containers are unmanaged or unknown |
| Docker network | Read-only Docker adapter | Discover and correlate only | No lifecycle ownership |
| DNS rewrite | AdGuard adapter and `adguard_managed_rewrites` | Create only when preview confirms no conflict; later edit/delete only with ownership and explicit policy | Managed only after upstream verification and SQLite commit; unmanaged records stay unmanaged after an explicitly confirmed edit |
| NPM proxy host | Read-only NPM adapter | Preview can show an existing host or a blocked/manual step; Apply must not mutate it | Existing host is unmanaged/unknown; local service link is not NPM ownership |
| Health check | Existing on-demand HTTP probe | Preview may perform a non-mutating preflight; post-apply verification is a read-only probe | A result is time-bound evidence, not resource ownership; no durable history currently exists |
| Graph edge | GraphService and manual-edge store | Derive automatic edges from direct evidence; keep operator links separate | Edge provenance is not resource ownership |

Use three ownership states: `managed` (the app has durable creation provenance and a verified current external key), `unmanaged` (observed but not created by the app, or explicitly edited while retaining unmanaged status), and `unknown` (source unavailable, identity ambiguous, or history insufficient). Ownership is per resource, not per service and not inferred from name equality.

For the first lifecycle implementation, retain AdGuard's existing ownership semantics behind an ownership-store interface. If a unified ledger is later selected, migrate existing AdGuard rows transactionally and keep one canonical source of truth; do not maintain two independently mutable ownership records. Record external drift separately: a missing or changed resource should be reported as drift and require a fresh preview, not silently recreated or reassigned.

Graph nodes cover Service, Docker container/network, DNS rewrite/domain, NPM proxy host/domain, and (in a later graph extension) health-check targets. Edges retain `source`, `evidence`, `confidence`, and `manual`. Lifecycle-created edges should use explicit operation provenance such as `evidence_source=lifecycle_operation`, include operation/step IDs, and be marked confirmed only when direct verified endpoint evidence supports the exact relation. Name similarity alone is never sufficient. A health result should carry check time, target URL class, latency and status, with credentials/query secrets removed.

## Operation state model

Operation statuses:

- `preview_ready`: read-only preview has been generated and has not expired.
- `awaiting_confirmation`: preview is eligible for explicit Apply.
- `applying`: durable operation exists and steps are being executed.
- `succeeded`: all required supported steps were verified.
- `partial`: at least one step succeeded and another definitively failed or was skipped/blocked.
- `failed`: no required effect succeeded and the operation ended with a definitive failure.
- `needs_reconciliation`: a write may have taken effect but could not be verified; no further write is allowed until reconciliation.
- `cancelled`: canceled before any external mutation began. Mid-operation cancellation is not supported initially.

Step statuses: `planned`, `running`, `succeeded`, `failed`, `skipped_existing`, `blocked`, `manual_action_required`, and `unknown`. `unknown` means an external side effect may have occurred; it must not be presented as failure or success.

Typical ordered steps: create catalog service; create DNS rewrite if requested and supported; verify rewrite; run configured HTTP checks; refresh graph evidence. Existing unmanaged matches are reported as `skipped_existing` or `manual_action_required`, never adopted. NPM host creation is blocked in the initial policy. The plan may tell the operator what manual NPM action is needed, but the operation cannot claim full success while that required action is unresolved.

## API contract proposal

These are proposed contracts only; none are implemented by this design task.

### `POST /api/lifecycle/previews`

Input: normalized service draft, requested capabilities, optional DNS desired state, and configured access targets. The server derives the actor from the trusted local boundary; it must not trust an arbitrary `initiator` field. Current identity is `local_operator`. Remote access requires an authenticated principal before Apply can be enabled.

Response `200`: `preview_id`, `expires_at`, `digest`, normalized draft, source availability, warnings, conflicts, and ordered steps. Each step includes action, safe resource reference, ownership state, evidence, precondition fingerprint, supported/blocked status, and whether it is required. No credentials, authorization headers, Docker environment values, private keys, or raw upstream exception text may appear.

### `GET /api/lifecycle/previews/{preview_id}`

Returns the stored preview and expiry state. It does not refresh sources; request a new preview to recalculate current state.

### `POST /api/lifecycle/operations`

Headers: `Idempotency-Key`. Body: `preview_id`, exact `digest`, and explicit confirmation of the displayed plan. Returns `202` with `operation_id` and initial state after durable operation/steps are committed. Idempotency keys are global to one SQLite database. The database stores only SHA-256 of the key and a request fingerprint that binds actor, preview ID/digest, normalized service snapshot, and ordered step contents (generated step IDs are excluded). An identical retry returns the original operation, including after its preview was consumed; reuse for different content returns `409`.

Before effects, compare preview expiry, digest, policy version and precondition fingerprints. Drift returns `409 stale_preview` with no effect. Authentication/authorization failures return `401/403`; invalid input `422`; unresolved conflicts `409`; unavailable planning source may yield a partial preview with explicit source status, while unavailable required source blocks Apply.

### `GET /api/lifecycle/operations/{operation_id}`

Returns operation state, timestamps, safe service identity, ordered step statuses/results, sanitized error codes, source availability and whether operator reconciliation is required. Polling must never expose credentials or raw upstream payloads.

### `POST /api/lifecycle/operations/{operation_id}/resume`

Explicitly resumes a paused/partial operation after a fresh read-only reconciliation. It accepts the expected operation version and confirmation of remaining actions. It never repeats an unknown write. If current state already matches the desired state, mark the step verified; if it does not, require a new preview or an explicit safe retry decision based on the action's idempotency semantics. Return `409` on stale operation version or unresolved state.

No lifecycle endpoint deletes a catalog service or external resource as automatic rollback. Any future delete workflow requires its own preview, ownership proof, confirmation and audit trail.

## Persistence model and future extensions

The foundational SQLite tables and transactional versioned migrations are implemented. Continue using SQLite migrations inside transactions for future extensions. Do not rely on `CREATE TABLE IF NOT EXISTS` alone for lifecycle schema evolution. Enable foreign key enforcement per connection and use `BEGIN IMMEDIATE` for operation/step claims and local ownership commits. Keep external HTTP calls outside long SQLite write transactions.

Current foundation tables and future additions:

- `lifecycle_previews` (implemented): `id`, safe normalized draft JSON, plan JSON, digest, policy version, created/expiry timestamps, source snapshot fingerprints, actor ID, consumed timestamp. Treat preview data as safe allowlisted data, not arbitrary upstream JSON.
- `lifecycle_operations` (implemented): `id`, optional `service_id`, minimal service snapshot, actor ID, status, preview ID/digest, SHA-256 idempotency-key hash, request fingerprint, created/updated/completed timestamps, operation version, sanitized terminal code, reconciliation flag. Retain audit rows after service deletion; avoid a cascading foreign key that erases history.
- `lifecycle_operation_steps` (implemented): `id`, operation ID, ordinal, resource kind, action, safe external key, status, ownership-at-plan, precondition fingerprint, safe intended-state JSON, safe observed-result JSON, sanitized error code, attempt count, started/completed timestamps, lease owner/expiry, fencing token, operation version captured at claim, and unique `(operation_id, ordinal)`.
- `lifecycle_resource_ownership` only if a unified ownership ledger is adopted: resource kind + canonical external key unique, service ID, ownership state, creator operation/step, first/last observed times and safe state fingerprint. Migrate AdGuard ownership atomically or keep AdGuard's existing table authoritative; never use two writable sources of truth.

Do not store passwords, tokens, Authorization, full Docker inspect data, container environment, NPM certificate metadata/private keys, arbitrary response bodies, or sensitive URL query strings. Hashes should be over canonical safe fields. Audit errors are stable codes plus user-safe messages, not exception strings.

## Failure handling and recovery

- **Source unavailable before preview**: show independent source status; allow preview only if unavailable sources are not required by the requested plan. Never fabricate an empty inventory as proof of no conflict.
- **Source unavailable before Apply**: block if the missing source is needed to prove uniqueness, ownership, or a precondition. Return a reason and require a new preview after recovery.
- **Validation/conflict**: make no changes; return field-level validation or safe conflict details.
- **Known rejection (for example AdGuard 401/403/409/429/5xx mapped by its adapter)**: record sanitized failure. Do not infer that every 5xx means no side effect.
- **Timeout/connection loss after a mutation request**: mark `unknown`, re-read the resource. If the exact desired state is visible, record verified success. If absent or read fails, retain `needs_reconciliation`; never blindly resend POST/PUT/DELETE. Existing AdGuard adapter already performs read-after-ambiguous-result and avoids blind retries; lifecycle must preserve that behavior and add durable operation-step state around it.
- **Process restart**: future recovery worker claims expired leases and reconciles `running`/`unknown` steps with GET-only reads; no recovery worker exists yet. Use per-operation version/lease and SQLite transaction to prevent two workers claiming a step. External calls stay outside DB locks. A first deployment should use one worker/replica; multi-process correctness needs tested leases and idempotent claiming, and cannot be obtained from the AdGuard process-local `RLock` alone.
- **Partial completion**: preserve successful steps and report remaining steps. Resume only after revalidating relevant preconditions. No automatic compensation because deleting a previously created DNS entry could remove an operator's subsequently edited resource.
- **Health failure after creation**: report the service and DNS creation as separate results. A failed probe does not prove that creation failed and does not trigger automatic deletion.
- **Concurrent requests**: unique idempotency key, preview consumption, operation version, serialized step claim, and resource uniqueness constraints prevent duplicate local operations. Adapter-level serialization remains necessary for AdGuard; the SQLite journal alone does not serialize external writers across other AdGuard clients.

## UI behavior

Add a separate Lifecycle page/flow, not more controls on the Dashboard. Show a draft summary, requested resources, ownership labels, exact effects, blockers, source health, evidence, preview expiry, and a clear review/confirm action. Keep Apply disabled when authentication, preconditions, or required sources are missing. Show progress per step and distinguish failed from unknown. A reconciliation-required state should direct the operator to inspect/reload, not offer a blind retry. Preserve the existing graph UI and show lifecycle provenance as its own category, separate from automatic Docker/NPM evidence and operator assertions.

## Implementation sequence and acceptance gates

1. Add a versioned migration framework and tests; no lifecycle writes yet.
2. Define typed lifecycle models, policies, ownership-store interface, safe serialization and state-transition tests.
3. Implement preview planner using existing adapters; test source outages, conflicts, IDN/DNS validation, stale snapshots and no-write behavior.
4. Add operation/step journal and idempotent API contracts with tests for duplicate Apply and state transitions.
5. Add executor for catalog + AdGuard only, preserving adapter locking and read-after-ambiguous-write behavior; add deterministic mock tests for each crash boundary.
6. Add recovery/reconciliation worker and multi-worker claim tests. Do not enable multiple replicas until proven.
7. Add UI preview/review/progress/reconciliation states and frontend tests.
8. Keep NPM, Docker mutation, TrueNAS and actual infrastructure integration excluded unless separately designed, authorized and tested in disposable environments.

Release gates: preview causes zero upstream writes; Apply requires authenticated operator and exact digest; each effect is durably journaled and verified; unknown outcomes never trigger blind retries; unmanaged resources remain unmanaged; secrets are absent from DB/API/logs; Docker requests remain GET-only via Socket Proxy; NPM remains read-only; unit/API/frontend and mock workflow tests pass. Real integration is a separate opt-in activity with a disposable test environment and explicit authorization.

## Foundation implementation status (2026-12)

Implemented after the design was written: versioned `schema_migrations`/`user_version` upgrades, a per-target-schema validated legacy DB backup, foreign-key-enabled connections, the lifecycle preview/operation/step/audit schema, typed models and transition guards, a SQLite journal with global-per-database hashed idempotency keys and request fingerprints, operation-version-bound fenced leases, strict safe-field serialization and sanitized error codes, and concurrency/restart/expiry tests. This is still foundation-only: there are no lifecycle Preview/Apply HTTP endpoints, no planner, no action dispatcher, and no AdGuard/Docker/NPM lifecycle calls.

The operator choice is a single trusted local operator for this prototype. Compose binds port 8000 to loopback, state-changing requests reject cross-origin browser Origins, and the journal records `local_operator` / `trusted_loopback`. There are no app passwords or sessions to persist or terminate; access relies on the local OS account. This boundary does not provide per-user attribution and is not suitable for LAN, Tailscale, reverse-proxy, or NAS exposure. Before Apply or remote access, implement authentication and session revocation, protect all existing mutating routes, and add CSRF tokens (same-origin checking remains defense in depth). The current AdGuard mutation lock is still process-local; one Uvicorn worker and one application replica remain required.

A worker may release a claimed step back to `planned` only with an explicit assertion that the action never began; release advances its fencing token and is audited. Once an action may have started, the only safe outcomes are verified success/failure or `unknown` followed by reconciliation.
