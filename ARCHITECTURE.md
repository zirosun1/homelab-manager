# Architecture

```mermaid
flowchart LR
  Browser[Frontend] -->|REST + Docker SSE| FastAPI
  FastAPI --> DockerAdapter[Docker Adapter]
  DockerAdapter -->|GET only| SocketProxy[Docker Socket Proxy]
  SocketProxy -->|read-only filtered API| Engine[Docker Engine]
  FastAPI --> NPMAdapter[NPM API Adapter]
  NPMAdapter -->|POST /tokens only for auth; GET resources| NPM[Nginx Proxy Manager]
  FastAPI --> AdGuardAdapter[AdGuard Adapter]
  AdGuardAdapter -->|Basic Auth; rewrite endpoints only| AdGuard[AdGuard Home]
  FastAPI --> SQLite[(SQLite catalog + manual links)]
```

## Docker

`DOCKER_MODE=mock|real` selects `DockerAdapter`. REAL mode has no Unix socket code path and uses `DOCKER_API_URL`. The Docker Socket Proxy is a separate optional Compose profile, with `POST=0`, restricted container/network/events categories, no host-published port, and the only read-only Docker socket mount. API list uses `all=1`; detail uses container inspect. Environment values are never serialized to frontend data. Networks and attached containers are normalized. SSE allows only lifecycle and network actions, with reconnect on proxy failure.

## NPM

`NPM_MODE=mock|real` selects `NPMAdapter`. REAL mode reads `NPM_BASE_URL`, `NPM_EMAIL`, and `NPM_PASSWORD` from server environment at startup. The official NPM login endpoint is `POST /api/tokens` with `{identity, secret}` and returns `{token, expires}` (or a 2FA challenge). Resource API calls use `Authorization: Bearer ...` and only GET. Token and expiry live in process memory; they are not persisted to SQLite or returned from any app route. Token expiry is checked before requests and a 401 triggers one fresh login/retry. NPM 2FA challenges are explicitly rejected because this prototype has no second-factor secret/configuration.

The adapter calls `/api/nginx/proxy-hosts?expand=certificate`, `/api/nginx/proxy-hosts/{id}`, `/api/nginx/redirection-hosts?expand=certificate`, `/api/nginx/dead-hosts`, and `/api/nginx/certificates`. Certificate data is allowlisted before it leaves the adapter; the NPM certificate `meta` object can include private key and DNS provider secrets. Proxy host certificate expiry is evaluated as valid, expiring (30 days), expired, or unknown.

## Correlation and SQLite

Backend correlation combines container network IP, aliases/name, internal/published ports, and Service Catalog URL/container metadata. A name match alone is low confidence. Manual mappings are stored in the `npm_service_links` table and override automatic suggestions. The UI can only save the local mapping; no NPM object is written.

## Errors and privacy

NPM invalid credentials return a generic 401; unavailable/timeout/malformed upstream responses return generic 502 responses. Error bodies, authorization headers, and secrets are not logged or sent to the frontend. A credential rotation is done by updating protected deployment environment and recreating the app. No NPM integration test targets a real instance unless `NPM_INTEGRATION=1` is deliberately set.

## Service Graph

```mermaid
flowchart LR
  Frontend[Service Graph UI] -->|GET graph + manual relationship CRUD| API[FastAPI]
  API --> Graph[GraphService]
  Graph --> Docker[Existing Docker Adapter]
  Graph --> NPM[Existing NPM Adapter]
  Graph --> Catalog[SQLite Service Catalog]
  API --> Manual[(SQLite manual graph relationships)]
  Docker --> Proxy[Docker Socket Proxy]
  Proxy --> Engine[Docker Engine]
  NPM --> NPMService[Nginx Proxy Manager]
```

`GraphService` normalizes adapter data into stable typed nodes and edges. Node IDs are namespaced (`docker_container:<engine-id>`, `docker_network:<engine-id>`, `service:<catalog-id>`, NPM host type plus NPM ID, and `domain:<lowercase-domain>`). Nodes have type, label, state, source, safe metadata, and a detail URL. Edges have source/target node IDs, one of `runs_on`, `connected_to`, `routes_to`, `exposes`, `belongs_to`, or `depends_on`, confidence, evidence, source, and manual flag.

## AdGuard Home

`ADGUARD_MODE=mock|real` selects an adapter that uses HTTP Basic Auth and only the official rewrite operations: `GET /control/rewrite/list`, `POST /control/rewrite/add`, `POST /control/rewrite/delete`, and `PUT /control/rewrite/update`. The OpenAPI schema defines rewrite list as an array of records with `domain`, `answer`, and optional `enabled`; no record type is sent because AdGuard derives A/AAAA/CNAME from the answer. The adapter derives the display type and treats missing `enabled` as unknown. Credentials are process environment only and never enter SQLite, response payloads, graph metadata, or logs. [Official OpenAPI schema](https://github.com/AdguardTeam/AdGuardHome/blob/master/openapi/openapi.yaml).

Mutation routes are synchronous FastAPI handlers protected by a process-local `threading.RLock`. It covers upstream read, conflict/ownership validation, one mutation, verification read, and SQLite ownership commit. Independent GETs do not take this lock. It serializes requests only inside one Python process; multiple Uvicorn workers or app replicas each have a separate lock, so deploy a single worker/replica for reliable write serialization until a distributed lock or database-backed lease is introduced.

Each mutation reads the current upstream list first, validates host/IP values and rejects existing target-domain conflicts, then calls one documented mutation endpoint. HTTP redirects are disabled in HTTPX; same-host, cross-host, and scheme-changing redirects are all rejected. Operators can use HTTP for a trusted LAN AdGuard endpoint, but should use a trusted LAN/network boundary because Basic Auth on HTTP is plaintext on that network. Credentials are never forwarded to a redirect destination.

If a mutation request times out, loses its connection, returns an unusable response, or its immediate verification read fails, the application performs a fresh GET and never repeats the POST/PUT. If the desired state is visible, the API returns success. If it is absent or cannot be read, a generic error tells the operator to inspect state before retrying. Creation ownership is committed only after a verified record appears; deletion ownership is retained until a verified read shows the record gone. Managed rename updates the ownership row in one SQLite transaction after verification. Unmanaged edits require explicit confirmation and remain unmanaged. A record changed or removed outside the app is treated as no longer addressable by its old stable ID; stale ownership for a missing record is removed after the fresh list confirms it is absent.

The adapter maps 401/403, 404, 409, 429, 5xx, invalid/empty JSON, timeout, and connection failure to sanitized app errors. Upstream response bodies and transport exception text are not included. Ownership is a local record of creation, not a claim that the row has not since been changed by an external operator. No batch cleanup or unrelated AdGuard settings operations exist. A version that omits `enabled` can still be read and edited without changing that field; UI reports it as unknown.

Graph adds `dns_server`, `dns_rewrite`, and `dns_endpoint`. CNAME answers create explicit domain edges and bounded (16 hop) chain links with cycle detection. A/AAAA answers create IP endpoint nodes with the address as evidence; they correlate to a Docker container only on exact inspected IP, and ambiguous IP matches are weak. Exact DNS domain equality may connect the rewrite to a Service Catalog URL hostname; similar names never match. An outage adds an unavailable source while Docker, NPM, and catalog nodes continue to render.

Confidence rules: `confirmed` requires direct engine facts or exact IP plus internal port evidence; `probable` requires a unique alias/name plus matching port or exact Service Catalog endpoint; `weak` is used for name-only or ambiguous matches; `unknown` is reserved for unproven relationships, which are not emitted as inferred edges. Matching names alone never establish a confirmed relation. Domain edges reflect NPM's declared domain list. The builder queries existing adapters and catches source errors independently, so available sources remain visible while source status reports unavailable/partial.

Manual edges live in `graph_manual_relationships` with a uniqueness constraint on source, target, and edge type. API validation checks both current endpoints and the allowed type pair. Safe endpoint snapshots allow manual edges to remain visible if their source temporarily disappears. Automatic graph data is never written to these rows. SQLite access tokens and secret values are not part of graph metadata.

## Engine identity, manual evidence, and refresh state

The configured adapter has `engine_id` from `DOCKER_ENGINE_ID` (default `local`). It is an identity label only; it does not add a remote connection. Host/container/network IDs include this stable value. Existing one-engine installs are migrated from legacy IDs (`host:docker-engine`, `docker_container:<id>`, `docker_network:<id>`) to the `local` namespace in manual relationship endpoints and stored node snapshots.

`GraphEdge.evidence_source` states what kind of evidence supports an edge. Automatic edges use the producing source (`docker`, `npm`, `service_catalog`) or `docker_npm_correlation`. Manual rows persist `operator_assertion`; their text evidence remains operator-provided. Manual edges are purple and dashed regardless of confidence. The browser manual form omits `confirmed`; API fields are preserved for compatibility, so clients must present `manual` and `evidence_source` as a separate category and must not style a manual `confirmed` value like a direct engine fact.

`cert_status(expires_on, now=None)` uses UTC and accepts a fixed clock for deterministic tests. Naive timestamps are interpreted as UTC.

The graph client stores the selected object ID, current transform, and filter values during polling. It fetches an unfiltered graph and applies filters locally so a filter change does not masquerade as source deletion. Selection is reconciled against each fresh document: current IDs replace old snapshots, source outages preserve the last snapshot with a temporary-unavailable label, and missing IDs from available sources clear the selection. The helper is a dependency-free browser/CommonJS module and its state and SVG markup tests use Node's built-in runner.

The deterministic synthetic performance checks cover 20, 100, 300, and 1,000 container nodes. They measure Python graph construction and Node SVG markup generation, not browser GPU paint or a real 1,000-container Engine request. At 1,000 nodes the current SVG representation is still small enough to build quickly in these local checks; if interactive browser paint becomes the bottleneck, the first migration should be a Canvas renderer such as Cytoscape.js Canvas/WebGL with a virtualized details panel. Canvas improves large-scene draw cost but reduces native DOM accessibility and requires separate focus/keyboard handling. SVG stays simpler and accessible for the current scale.


One local synthetic run measured graph construction / SVG markup generation as 20 containers: 0.601 / 0.086 ms; 100: 1.733 / 0.223 ms; 300: 5.875 / 0.858 ms; 1,000: 27.829 / 2.027 ms. The browser was smoke-checked with the real local Docker graph at its current 20 nodes. These timings do not measure DOM paint/interaction at 1,000 nodes or API latency from an Engine with 1,000 containers.

## Service Lifecycle Management (design)

The proposed lifecycle workflow is documented in [LIFECYCLE_DESIGN.md](LIFECYCLE_DESIGN.md). Its foundation exists, but Preview/Apply and lifecycle execution are not implemented. The design places a planner over the existing adapters, emits an immutable read-only preview, and requires an authenticated operator to confirm the exact preview digest before creating a durable operation journal. The executor records each step before and after effects, verifies external state, and exposes partial or unknown outcomes instead of retrying uncertain writes.

Initial write scope is Service Catalog plus policy-approved AdGuard DNS rewrites. Docker remains GET-only through Socket Proxy; NPM remains read-only; neither discovered Docker/NPM resources nor existing DNS rows become managed through correlation. Existing AdGuard ownership is the source of truth until a transactional migration to any unified ledger is designed. Lifecycle graph provenance must remain distinct from both direct adapter evidence and `operator_assertion` manual relationships.

The versioned migration runner and operation/step journal foundation exist, but there is no authenticated principal, Preview Planner, Apply API, lifecycle action dispatcher, network-aware service target model, or health history. The AdGuard mutation lock is process-local and is insufficient for multiple workers. Apply remains unavailable until remote authentication and complete reconciliation/execution behavior are implemented. Preview/API/state/persistence contracts and failure policy are specified in [LIFECYCLE_DESIGN.md](LIFECYCLE_DESIGN.md).

## Lifecycle foundation status

The versioned migration runner and SQLite journal foundation are now implemented; preview planning and Apply are not. Migrations use `schema_migrations` plus SQLite `user_version`, validate the version ledger, apply sequentially under `BEGIN IMMEDIATE`, preserve the current service/graph/NPM/AdGuard tables, and retain a quick-checked backup per target schema version for an existing database. Existing backups must also match the current source's logical SQLite dump fingerprint; changed source contents stop migration and preserve the prior backup for operator review. Interrupted `.tmp` backups are safely recreated under a process-shared migration lock. New operation and step tables retain audit history independently of service deletion. SQLite foreign keys are enabled on every connection. Lifecycle journal snapshots use a strict safe-field allowlist; arbitrary response bodies, credential-like fields, oversized values, private-key material, URL userinfo, and non-HTTP(S) URL schemes are rejected, while HTTP(S) query/fragment data is removed wherever URLs occur in string fields. Caller idempotency keys are hashed before storage.

Operator model for the current prototype is **single trusted local operator**: Compose publishes the UI/API only on `127.0.0.1:8000`; the actor recorded by the foundation is `local_operator` with `trusted_loopback` provenance. No application password or session secret is stored. State-changing HTTP requests with a browser `Origin` must match the request origin, and cross-origin mutation is rejected. This relies on the host OS account and local-only port binding; other local processes and trusted Compose-network peers are inside this boundary. There is no remote/Tailscale/NAS access policy or per-user attribution. Before any remote deployment or Lifecycle Apply, add authenticated sessions or a trusted reverse proxy, protect every existing mutating route, and use an explicit CSRF token/session policy. Do not override the loopback port binding to expose the current prototype.

The journal provides atomic operation/step leases and monotonically increasing operation versions/step fencing tokens. Expired in-flight steps become `unknown` and the operation moves to `needs_reconciliation`; workers cannot claim unknown steps. The foundation has no action dispatcher and cannot call AdGuard, Docker, or NPM. Internal test actions are the only exercised worker behavior. No AdGuard ownership table was added or duplicated.

A step lease may be released back to `planned` only when the worker can assert that the action never started; this path advances the fencing token and is audited. Each step is bound to the operation version at claim time; writes require both leases to still be current and unexpired. Every lease/state update advances the operation version. Any action that may have started must finish with a known result or become `unknown` and require reconciliation. Expired operation-only leases can be reclaimed while steps remain planned. An expired running step is moved to `unknown` and the operation to `needs_reconciliation`, even if the operation lease has not expired; stale finish/release calls fail. Recovery is claim-triggered only: without a later claimant, an expired operation can remain marked applying until a future reaper/heartbeat is implemented. Idempotency scope is global to one SQLite database; the stored key is SHA-256 hashed and a second fingerprint binds actor, preview ID/digest, service snapshot, and normalized steps. Audit rows are append-only by SQLite trigger and operation deletion is restricted by foreign keys.
