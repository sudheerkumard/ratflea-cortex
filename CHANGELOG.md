# Changelog — NERVE Cortex™

All notable changes to this product. © 2026 Sudheer Kumar. Proprietary.

## [1.1.0] — 2026-11-13
### Added
- **Persistence tier** (`backend/app/store.py`): pluggable memory / SQL (PostgreSQL via SQLAlchemy,
  SQLite for dev) / OpenSearch backends; analysis snapshots + append-only audit trail; `/api/store/*`
  query endpoints; graceful fallback to memory.
- **Production security**: API-key/bearer auth + 4-role RBAC, configurable CORS, security headers,
  request IDs, `/api/ready` probe; `security:` config block.
- **Deployment**: hardened `deploy/docker-compose.prod.yml` (TLS via Caddy + PostgreSQL), Kubernetes
  manifests (`deploy/kubernetes/`), air-gapped build path.
- **Natural-language query (NLQ)** in the console Search view.
- **Enterprise docs**: PRODUCT_DOCUMENT, PRODUCT_OVERVIEW, DATA_SECURITY, STORAGE, SECURITY, ROADMAP,
  CHANGELOG, CONTRIBUTING, docs index, and the end-to-end architecture diagram (`docs/img/`).
- Tests: auth/RBAC and persistence suites (24 total passing).

### Changed
- CORS is now config-driven (no longer `*` when auth is enabled). Version → 1.1.0.

## [1.0.0] — 2026-10
- Initial product build: config-driven engine, console (28 views), agentic AI, OT-safe SOAR,
  compliance, plugin marketplace, passive-sensor spec, demo scenarios.
