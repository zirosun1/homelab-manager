# Homelab Manager

Local-first homelab dashboard with read-only Docker and Nginx Proxy Manager adapters. Docker can use mock fixtures or the local Engine through Socket Proxy. NPM can use mock data or an explicitly configured read-only API user. No TrueNAS instance is accessed.

## Start locally

```sh
docker context use desktop-linux
docker compose up -d --build
```

Open <http://localhost:8000>. Defaults are `DOCKER_MODE=mock`, `DOCKER_ENGINE_ID=local`, and `NPM_MODE=mock`.

## Use real local Docker Desktop

```sh
DOCKER_MODE=real docker compose --profile docker-proxy --profile docker-tests up -d --build
```

`docker-proxy` is private to the Compose network, allows only configured read endpoints with `POST=0`, and is the only container with a read-only Docker socket mount. The app itself has no socket mount. `docker-tests` adds disposable running/stopped containers and a bridge network.

## Configure NPM

The official NPM OpenAPI schema documents `POST /api/tokens` for login and GET endpoints for Proxy Hosts, Redirection Hosts, Dead Hosts, and Certificates. Resource calls use Bearer JWT. Proxy Hosts are requested with `expand=certificate`; certificate expiry is read from `expires_on`. See the [official NPM API schema](https://github.com/NginxProxyManager/nginx-proxy-manager/blob/develop/backend/schema/swagger.json), [token request schema](https://github.com/NginxProxyManager/nginx-proxy-manager/blob/develop/backend/schema/paths/tokens/post.json), and [certificate schema](https://github.com/NginxProxyManager/nginx-proxy-manager/blob/develop/backend/schema/components/certificate-object.json).

Create a local ignored env file and limit its file permissions:

```sh
cp .env.example .env
chmod 600 .env
```

Set these values in `.env` using a dedicated NPM user with view-only permissions for Proxy Hosts, Redirection Hosts, Dead Hosts, and Certificates:

```dotenv
NPM_MODE=real
NPM_BASE_URL=http://npm-host-or-service:81
NPM_EMAIL=readonly-user@example.invalid
NPM_PASSWORD=replace-with-local-secret
```

`NPM_BASE_URL` is the NPM origin (the client adds `/api`). Then recreate the app:

```sh
docker compose up -d --build
```

The token is kept in process memory only, never SQLite or browser state. The adapter refreshes it before expiry and reauthenticates once after a 401. Changing credentials means updating the protected env file and recreating the app. Do not commit `.env` or paste credentials into frontend fields. Accounts requiring NPM 2FA are reported as unsupported; no challenge token is returned to the browser. The NPM integration stays in mock mode in this workspace because no real NPM connection was authorized.

All NPM resource operations are GET. The one authentication request is the documented `POST /api/tokens`; no host, certificate, or credential mutation API is called. The local `PUT /api/npm/proxy-hosts/{id}/link` only saves a Homelab Manager SQLite association and does not send anything to NPM.

## Reverse Proxy dashboard and correlation

The Reverse Proxy panel shows domains, backend scheme/host/port, SSL state, certificate expiry, enabled state, and an evidence-based Docker/Service Catalog match. Filters include all, active, disabled, no SSL, and certificate problems. Automatic correlation uses backend IPs, network aliases, container names, port evidence, and Service Catalog metadata. Name-only matches stay low confidence. “Link” stores an explicit local association in SQLite.

## Tests

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/pytest -q
DOCKER_MODE=real NPM_MODE=mock docker compose --profile docker-proxy --profile docker-tests up -d --build
DOCKER_INTEGRATION=1 .venv/bin/pytest -q tests/test_docker_integration.py
```

NPM real integration is opt-in and was not run here. After configuring a disposable NPM test account, run:

```sh
set -a
. ./.env
set +a
NPM_INTEGRATION=1 .venv/bin/pytest -q tests/test_npm_integration.py
```

This test performs only login and GET requests. It does not create/change/delete hosts, certificates, or credentials.

Latest Lifecycle Foundation audit verification: **96 passed, 7 skipped** in the Python suite and **8 passed** in Node frontend tests. The local Compose app was rebuilt in mock mode and `/api/health` returned HTTP 200 on loopback. Docker integration and real AdGuard/NPM tests were not run for the audit; TrueNAS was not contacted.

## Stop

```sh
docker compose --profile docker-proxy --profile docker-tests down
```

This stops the app and local Docker fixtures without deleting SQLite. Add `-v` only when intentionally removing the database volume.

## Service Graph

Open <http://localhost:8000/graph> for the interactive infrastructure map. It combines Docker containers/networks, NPM proxy/redirection/dead hosts and domains, and Service Catalog entries. Use type, state, source, confidence, and text filters. Wheel zooms, dragging pans, and clicking a node shows metadata and adjacent nodes. Select an edge to inspect its evidence. Environment values, NPM credentials, bearer tokens, and certificate private material are never graph metadata.

Automatic relationship confidence follows explicit evidence:

- `confirmed`: direct Docker facts (container-to-engine, inspected network attachment, NPM declared domain) or an exact container network IP plus internal backend port.
- `probable`: a unique backend match through a network alias/container name with matching port, or an exact Service Catalog endpoint match.
- `weak`: name/alias without port proof or an ambiguous endpoint match.
- `unknown`: evidence is insufficient to infer a relationship; the builder omits inferred edges rather than inventing a confirmed link.

Manual edges are saved in SQLite table `graph_manual_relationships` and survive a Compose restart. The UI can create, edit, and delete these local relationships. Endpoint/type pairs are validated and duplicate pairs are rejected. Automatic edges are regenerated on every graph request; manual edges are merged afterward and retained during source outages using safe node snapshots.

Graph APIs: `GET /api/graph` (query: `node_type`, `state`, `source`, `confidence`, `q`), `GET /api/graph/nodes/{node_id}`, `GET /api/graph/edges/{edge_id}`, and `GET|POST|PUT|DELETE /api/graph/manual-relationships[/{edge_id}]`.

## Architecture hardening

`DOCKER_ENGINE_ID` identifies the one configured Docker adapter; it defaults to `local`. Container/network node IDs are `docker_container:<engine_id>:<engine_object_id>` and `docker_network:<engine_id>:<engine_object_id>`, with one `host:docker-engine:<engine_id>` node per adapter. Give a configured engine ID a stable value before changing it. No additional engine connections are created by this option. Existing single-engine deployments keep working with the default `local`; old manual relationship endpoints and node snapshots are migrated on SQLite access.

Manual relationships retain `source=manual` and persist `evidence_source=operator_assertion`. This identifies an operator assertion, not Docker/NPM evidence. The UI renders manual edges with a purple dashed line and labels the evidence category; its confidence selector does not offer `confirmed`. The existing CRUD fields remain accepted for API compatibility, and consumers should always check `manual` and `evidence_source` before interpreting confidence.

Certificate classification accepts an optional fixed `now` value in `cert_status(expires_on, now=...)`. Naive values are interpreted as UTC, then compared in UTC. This makes expiry tests deterministic.

The graph polls the full current document, reconciles selection by stable ID, then filters client-side. It preserves filter controls and viewport transform across refreshes, refreshes details when an ID reappears, shows source outages as temporary unavailability, and clears selection when an available source reports the object gone. The pure state/layout helper is tested using Node's built-in test runner (no package dependency): `.venv/bin/pytest -q tests/test_graph_ui_state.py`.


Synthetic performance sample (single local run; Python graph build and Node SVG markup generation, not browser paint):

| Docker containers | Graph build | SVG markup generation |
| ---: | ---: | ---: |
| 20 | 0.601 ms | 0.086 ms |
| 100 | 1.733 ms | 0.223 ms |
| 300 | 5.875 ms | 0.858 ms |
| 1,000 | 27.829 ms | 2.027 ms |

The UI was also opened against the local Compose graph. The 1,000-item SVG DOM paint/interaction path was not benchmarked in a browser.

## AdGuard Home DNS rewrites

AdGuard uses `ADGUARD_MODE=mock|real`. Configure `ADGUARD_BASE_URL`, `ADGUARD_USERNAME`, and `ADGUARD_PASSWORD` in a protected, untracked `.env` file; the adapter uses HTTP Basic Auth on the backend. The official OpenAPI endpoints used are `GET /control/rewrite/list`, `POST /control/rewrite/add`, `POST /control/rewrite/delete`, and `PUT /control/rewrite/update`. The list is an array of `{domain, answer, enabled?}` records; type is derived from the answer as A, AAAA, or CNAME. Older versions without `enabled` are shown as unknown. See [AdGuard Home OpenAPI](https://github.com/AdguardTeam/AdGuardHome/blob/master/openapi/openapi.yaml).

```dotenv
ADGUARD_MODE=mock
ADGUARD_BASE_URL=http://adguard-home:3000
ADGUARD_USERNAME=
ADGUARD_PASSWORD=
```

DNS Rewrites are shown on the Dashboard. Each mutation refreshes AdGuard's current rewrite list, rejects duplicates/conflicts and validates hostnames/IPs. Existing records are unmanaged. SQLite records only the IDs/pairs created by Homelab Manager; password and Authorization headers are never stored. Update/delete of an unmanaged record requires explicit operator confirmation and does not assign ownership.

All mutations serialize through a process-local lock across read, validation, write, verification, and ownership commit. This covers one Python process only; do not run multiple Uvicorn workers or replicas if reliable write serialization is required. HTTPX does not follow redirects, including same-host redirects, so Basic Auth cannot be forwarded to another host or scheme. Trusted LAN HTTP remains available but transmits Basic Auth without transport encryption on that LAN.

After an ambiguous write timeout/connection failure the app rereads the rewrite list and does not retry the mutation. It returns success only when the desired record state is visible; otherwise it reports that the operator must verify state before retrying. Ownership is added/updated/removed only after the relevant state is confirmed. No bulk sync/cleanup or other AdGuard settings API exists. Real AdGuard integration tests require a disposable test instance and `ADGUARD_INTEGRATION=1`; they are not run by default.

```sh
ADGUARD_MODE=mock docker compose up -d --build
.venv/bin/pytest -q tests/test_adguard.py
.venv/bin/pytest -q tests/test_adguard_hardening.py tests/test_adguard_ui.py
node --test tests/adguard_ui.test.cjs
```

## Service Lifecycle Management design

A design-only proposal is available in [LIFECYCLE_DESIGN.md](LIFECYCLE_DESIGN.md). It specifies read-only previews, explicit digest-bound confirmation, durable per-step status, ownership boundaries, and reconciliation of uncertain outcomes. Lifecycle execution is not implemented. There is no application authentication or lifecycle action worker yet, so Apply must remain disabled until those pieces are implemented and tested. The proposed initial scope is catalog entries and explicitly owned AdGuard rewrites; Docker remains read-only through Socket Proxy and NPM remains read-only.

## Local operator boundary

Compose publishes the app at `127.0.0.1:8000` only. The prototype records lifecycle foundation actions as the single `local_operator`; it has no application login or session. State-changing browser requests must be same-origin. Do not change the port mapping to expose the app to LAN/Tailscale or place it behind a remote proxy yet. Remote access and Lifecycle Apply require authentication, session revocation, protection for all mutation routes, and explicit CSRF tokens. The Lifecycle journal foundation exists, but lifecycle Preview/Apply and external lifecycle actions are not implemented. See [LIFECYCLE_AUDIT.md](LIFECYCLE_AUDIT.md) for audited guarantees and remaining limits.
