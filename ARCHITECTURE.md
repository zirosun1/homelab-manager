# Architecture

```mermaid
flowchart LR
  Browser[Frontend] -->|REST + Docker SSE| FastAPI
  FastAPI --> DockerAdapter[Docker Adapter]
  DockerAdapter -->|GET only| SocketProxy[Docker Socket Proxy]
  SocketProxy -->|read-only filtered API| Engine[Docker Engine]
  FastAPI --> NPMAdapter[NPM API Adapter]
  NPMAdapter -->|POST /tokens only for auth; GET resources| NPM[Nginx Proxy Manager]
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

Confidence rules: `confirmed` requires direct engine facts or exact IP plus internal port evidence; `probable` requires a unique alias/name plus matching port or exact Service Catalog endpoint; `weak` is used for name-only or ambiguous matches; `unknown` is reserved for unproven relationships, which are not emitted as inferred edges. Matching names alone never establish a confirmed relation. Domain edges reflect NPM's declared domain list. The builder queries existing adapters and catches source errors independently, so available sources remain visible while source status reports unavailable/partial.

Manual edges live in `graph_manual_relationships` with a uniqueness constraint on source, target, and edge type. API validation checks both current endpoints and the allowed type pair. Safe endpoint snapshots allow manual edges to remain visible if their source temporarily disappears. Automatic graph data is never written to these rows. SQLite access tokens and secret values are not part of graph metadata.
