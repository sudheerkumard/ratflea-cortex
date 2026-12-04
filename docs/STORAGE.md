# RAT Flea Cortex™ — Persistence tier (data layer)

> Community Edition · © 2026 Sudheer Kumar · Apache-2.0

RAT Flea Cortex has a pluggable storage layer (`backend/app/store.py`). The engine, API and console are identical
across backends; only the data tier changes.

## Backends
| Backend | Use | Selection |
|---|---|---|
| `memory` | demo / PoC (default) — in-process, nothing persisted | default |
| `sql` | **production** — PostgreSQL (SQLite for dev/test) | `DATABASE_URL` |
| `opensearch` | search tier — OpenSearch/Elasticsearch | `OPENSEARCH_URL` |
| `tiered` | **hot search + object-store cold** (v1.9) | `NERVE_HOT_STORE` + `NERVE_COLD_BUCKET` (or local dir) |

Select with the `storage.backend` field in `config/nerve.config.yaml`, or the `NERVE_STORE` env var
(env wins). The SQL backend uses **SQLAlchemy**, so the same code runs on PostgreSQL in production and
SQLite in development — one DSN switches between them.

### Tiered (hot + cold)
The `tiered` backend wraps a hot search tier (OpenSearch or SQL) with an immutable **object-store cold
tier** (`ColdArchive`: S3/MinIO via boto3, or a local object directory). Every analysis is written to
both; a rollover policy ages runs out of the hot tier by **count and age**, while the cold tier keeps
gzip-compressed, write-once snapshots for the full retention horizon and restores them on demand
(read-through). Endpoints: `GET /api/store/archive`, `POST /api/store/archive/restore`.

```yaml
storage:
  backend: tiered
  hot: opensearch            # or sql
  cold: { bucket: nerve-cold, endpoint: https://minio:9000, prefix: nerve/cold }  # omit bucket → local dir
  policy: { max_hot_runs: 50, max_hot_age_days: 7 }
```
Env overrides: `NERVE_HOT_STORE`, `NERVE_COLD_BUCKET`, `NERVE_COLD_ENDPOINT`, `NERVE_COLD_PREFIX`,
`NERVE_COLD_PATH`, `NERVE_HOT_MAX_RUNS`, `NERVE_HOT_MAX_AGE_DAYS`.

```yaml
# config/nerve.config.yaml
storage:
  backend: sql
  retention_days: 365
```
```bash
NERVE_STORE=sql DATABASE_URL="postgresql+psycopg://cortex:***@db:5432/cortex" uvicorn app.main:app
```

## What is persisted
- **Analysis snapshots** per run: incidents, alerts, events (pruned to the last N runs).
- **Audit trail**: append-only record of every engine update, reload and scenario load — the basis for
  tamper-evident governance.

## Query it (proves the tier is live)
| Endpoint | Returns |
|---|---|
| `GET /api/store/health` | backend, readiness, row counts |
| `GET /api/store/incidents` | persisted incidents (latest run) |
| `GET /api/store/alerts` | persisted alerts |
| `GET /api/store/events?q=` | full-text-ish event search |
| `GET /api/store/audit` | the audit trail |
`GET /api/ready` also reports the store backend and readiness.

## Resilience
If the selected backend's driver or server is unavailable, RAT Flea Cortex logs a warning and **falls back to
memory** — a deployment never hard-fails on storage. Persistence writes are best-effort and never block
analysis.

## Production notes
- PostgreSQL ships in `deploy/docker-compose.prod.yml` (service `db`, encrypted volume, healthcheck).
- Driver `psycopg[binary]` is in `requirements.txt`; `opensearch-py` is an optional extra.
- Size the datastore to `storage.retention_days` and your event volume; use hot (OpenSearch/ClickHouse)
  + cold (object store) tiers for long retention. Data stays inside the customer's environment.
