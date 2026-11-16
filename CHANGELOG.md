# Changelog — NERVE Cortex™

All notable changes to this product. Proprietary and unpublished work of Sudheer Kumar; patent application in preparation.

## [1.2.0] — 2026-11-16
### Added — roadmap "Next" delivered, production hardening
- **Physics / process-aware engine** (`backend/app/physics.py`, `config/engine/physics.yaml`):
  config-driven rate-of-change, cross-tag interlock, safety-trip-tamper and flatline/loss-of-view
  detections (implements CTX-F-02/03/06/08). Add or tune a model = config change, no code release.
- **Third-party sensor adapters** (`backend/app/adapters.py`): normalize Nozomi / Claroty / Dragos /
  CEF / generic sensor alerts into NERVE telemetry for native re-detection. `POST /api/ingest/adapter`.
- **Threat-intel automation** (`backend/app/intel.py`, `config/intel/indicators.yaml`): IoC matching +
  auto-enrichment, actor attribution by ATT&CK-for-ICS technique, threat-informed coverage score, feed
  scheduler (CISA KEV / ATT&CK ICS / MISP / Dragos WorldView; air-gapped-safe). `/api/intel*`.
- **Natural-language hunting** (`backend/app/hunt.py`): NL→structured-filter hunt over the live
  analysis, prebuilt + saved hunt library. `/api/hunt*`.
- **Guided pilot onboarding** (`backend/app/onboarding.py`): five-step checkable sequence with
  readiness %, sensor registry. `/api/onboarding/*`, `nervectl check`, `nervectl onboard`.
- **Compliance evidence exports** (`backend/app/compliance_export.py`): mapped, SHA-256-manifested
  evidence bundles (json/csv/html/md) linking controls to the detections that evidence them.
  `/api/compliance/export`, `nervectl export-compliance`.
- **Ops hardening** (`backend/app/ops.py`): Prometheus `/metrics` (dependency-free), `/api/version`,
  per-IP rate limiting, optional JSON logging, and a fail-fast production preflight (`NERVE_ENV`,
  `NERVE_STRICT`).
- Tests: physics, adapters, intel+hunt, onboarding+compliance, ops suites — **73 total passing**.

### Changed
- Removed the "©" / "All rights reserved" / "patent-pending" wording across code and config headers
  (no registration granted yet → "Proprietary and unpublished work; patent application in preparation").
- Version → 1.2.0.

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
