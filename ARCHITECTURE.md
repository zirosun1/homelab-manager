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

Mutation APIs read the current upstream list first, validate host/IP values, reject existing target-domain conflicts, then call one documented mutation endpoint. Ownership is recorded by stable hash of normalized domain + answer only after create succeeds. Existing records remain unmanaged. Update/delete of unmanaged records requires an explicit confirmation flag; that operation does not grant Homelab Manager ownership. No batch cleanup or unrelated AdGuard settings operations exist. A version that rejects `enabled` can be used with the field omitted; the UI reports that state as unknown.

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
