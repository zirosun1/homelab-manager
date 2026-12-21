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
