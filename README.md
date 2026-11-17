<div align="center">

# NERVE Cortex™

### Proprietary OT · IIoT · IoT SIEM + SOAR for critical infrastructure

**Detect · correlate · decide · respond — safely — on one config-driven engine.**

© 2026 Sudheer Kumar · Proprietary ([LICENSE](LICENSE)) · **Patent-pending** · Version 1.1

</div>

---

NERVE Cortex is a single platform that secures **IT, OT and IIoT/IoT** together: it reads OT protocols
down to the process variable, detects with eight engines (including a **physics/process-aware** engine),
correlates weak signals into real incidents, investigates them with an **autonomous agentic AI**, and —
uniquely — can **respond near a live process without endangering it**. Its entire engine is driven by a
proprietary, schema-validated configuration that a human, the `nervectl` CLI, or an AI can update, with
safety invariants that **no update can weaken**.

![NERVE Cortex architecture](docs/img/architecture.png)

## What it solves
- **Blind spots** — <10% of OT networks have real monitoring; NERVE sees every domain, IT to the process floor.
- **Two half-solutions** — IT SIEMs can't read OT; OT monitors detect but don't safely respond, unify SIEM/SOAR, or offer a config-driven engine. NERVE does all of it.
- **Unsafe automation** — generic SOAR can trip a process. NERVE **simulates every response on a digital-twin first** and can never write to a controller.
- **Static engines** — rules are hard-coded elsewhere. NERVE's engine is **updatable as data, safely**.

## The invention (patent-pending)
A combination no competitor offers: a **config-driven, LLM-updatable engine with protected safety
invariants**, **physics-residual detection**, and **simulate-before-act** OT-safe response. See
[`docs/PRODUCT_DOCUMENT.md §4`](docs/PRODUCT_DOCUMENT.md).

## Capabilities at a glance
| Area | Highlights |
|---|---|
| **Detection** | 8 engines, 261 rules, full MITRE ATT&CK for ICS, per-function-code & per-vendor, physics/process-aware |
| **Protocol coverage** | **812 recognized** (protocols + variants + device profiles) across a two-tier model — **19 deep-DPI** (function-code decode) + 326 identified by port/ethertype/signature + 467 device profiles |
| **Correlation** | entity graph, ICS kill chain, Purdue attack path, exposure-weighted scoring |
| **Agentic AI** | autonomous investigation, predictive next-move, natural-language query, explainable MLOps |
| **OT-safe SOAR** | safety tiers, digital-twin simulation, controller-write ban, human-in-the-loop |
| **Coverage science** | live ATT&CK-ICS %, adversary-TTP %, capability matrix vs the market |
| **Console** | 30 operational views incl. live alerts, network map, threat hunting, CISO dashboard |
| **Governance** | IEC 62443 & NERC CIP mapping, tamper-evident audit, RBAC, reports (JSON/MD/CSV) |
| **Threat intel** | live STIX 2.x / TAXII 2.1 / MISP feed loaders, runtime IoC matching, actor attribution (air-gapped-safe) |
| **Collection** | **NERVE-PS** native passive sensor (GA) — SPAN/TAP + PCAP, 19 protocols; sensor-agnostic adapters (Nozomi/Claroty/Dragos/CEF) |
| **Platform** | config-driven engine, plugin marketplace (33 connectors), hot + object-store cold storage tiering |
| **Access** | web-GUI login — JWT sessions, 4-role RBAC, enterprise **OIDC SSO**, lockout + audit; service-account API keys ([`docs/AUTHENTICATION.md`](docs/AUTHENTICATION.md)) |

## Quickstart

### Demo / PoC (one command)
```bash
docker compose up --build        # → console http://localhost:8000
```
Open the **Console** at `/`, **API docs** at `/api/docs`. Runs with an in-memory store — nothing to configure.

### Production (TLS + auth + PostgreSQL persistence)
```bash
cd deploy
cp ../.env.example .env           # set NERVE_DOMAIN, DB_PASSWORD, NERVE_KEY_* (openssl rand -hex 24)
docker compose -f docker-compose.prod.yml up -d
```
Brings up the API (auth on, hardened), a **Caddy TLS** proxy, and **PostgreSQL** as the durable data
tier. Kubernetes manifests are in [`deploy/kubernetes/`](deploy/kubernetes). Full guide:
[`deploy/README.md`](deploy/README.md).

### Local Python
```bash
make install && make run          # http://localhost:8000
make test                         # 24 tests (engine, auth/RBAC, persistence)
```

## Data tier (live, not in-memory)
Set the backend in [`config/nerve.config.yaml`](config/nerve.config.yaml) (`storage.backend`) or by env:
| Backend | Use | Config |
|---|---|---|
| `memory` | demo/PoC (default) | — |
| `sql` | production | `DATABASE_URL=postgresql+psycopg://…` (PostgreSQL; SQLite for dev) |
| `opensearch` | search tier | `OPENSEARCH_URL=https://…` |
| `tiered` | hot search + object-store cold | `NERVE_HOT_STORE=opensearch` · `NERVE_COLD_BUCKET=…` (S3/MinIO) or local dir |
Persists analysis snapshots + a tamper-evident audit trail; queryable at `/api/store/*`. The `tiered`
backend ages runs out of the hot tier by count/age and keeps immutable copies in the cold tier for the
full retention horizon, restored on demand (`/api/store/archive`). Falls back to memory if the backend is
unreachable, so a deployment never hard-fails on storage. See [`docs/STORAGE.md`](docs/STORAGE.md).

### Native passive sensor (NERVE-PS)
```bash
./sensor/nerve-ps capture.pcap --collector https://cortex.local/api/ingest/telemetry --api-key $NERVE_KEY
```
Read-only SPAN/TAP or PCAP decode to NERVE telemetry; forwards to the collector (or `--out` for
air-gapped side-load). See [`docs/NERVE_PASSIVE_SENSOR_SPEC.md`](docs/NERVE_PASSIVE_SENSOR_SPEC.md).

## Security
Secure by default: API-key/bearer **auth + 4-role RBAC**, TLS 1.2+, security headers, non-root read-only
container, default-deny egress, protected safety invariants, **all data stays in the customer's
environment**. See [`SECURITY.md`](SECURITY.md) and [`docs/DATA_SECURITY.md`](docs/DATA_SECURITY.md).

## Documentation
Full index: [`docs/README.md`](docs/README.md).

| Doc | What |
|---|---|
| [PRODUCT_OVERVIEW](docs/PRODUCT_OVERVIEW.md) | 2-page executive overview |
| [PRODUCT_DOCUMENT](docs/PRODUCT_DOCUMENT.md) | Full product & technical document (architecture, invention, capabilities, source, requirements, data security) |
| [PATENT_PACKAGE](docs/PATENT_PACKAGE.md) | Complete patent filing package — specification, claims, abstract, drawings, checklist (+ [filing guide](docs/PATENT_FILING_GUIDE.md)) |
| [PATENT_DISCLOSURE](docs/PATENT_DISCLOSURE.md) | Invention disclosure for patent counsel (draft claims, enablement, source-code map) |
| [STREAMING](docs/STREAMING.md) | Real-time ingestion (syslog/MQTT/Kafka/HTTP) |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Architecture & data flow |
| [DATA_SECURITY](docs/DATA_SECURITY.md) | Data classes, storage, encryption, residency, AI isolation |
| [DEPLOYMENT](docs/DEPLOYMENT.md) · [deploy/README](deploy/README.md) | Production deployment (Docker/K8s/air-gapped) |
| [STORAGE](docs/STORAGE.md) | Persistence tier |
| [API_REFERENCE](docs/API_REFERENCE.md) | REST API |
| [INSTALL_SOP](docs/INSTALL_SOP.md) · [DEMO_SOP](docs/DEMO_SOP.md) · [POC_RUNBOOK](docs/POC_RUNBOOK.md) | Operations |
| [LLM_UPDATE](docs/LLM_UPDATE.md) | How a person / CLI / LLM updates the engine |
| [NERVE_PASSIVE_SENSOR_SPEC](docs/NERVE_PASSIVE_SENSOR_SPEC.md) | Native sensor design |
| [ROADMAP](ROADMAP.md) · [CHANGELOG](CHANGELOG.md) | Direction & history |

## Repository layout
```
NERVE-Cortex/
├── backend/app/     FastAPI engine · security.py · store.py · nerve_config.py · schema.py · agent.py
├── config/          ★ proprietary single source of truth (rules, playbooks, connectors, scenarios, security, storage)
├── frontend/        the console (index.html)
├── deploy/          docker-compose.prod.yml · Caddyfile · kubernetes/ · README
├── docs/            product, architecture, security, deployment, operations, API  (+ img/)
├── scripts/         run_local.sh · build_wheelhouse.sh
└── docker-compose.yml · Makefile · LICENSE · SECURITY.md · README.md
```

## Technology
Python 3.12 / FastAPI (engine & API), single-file HTML+CSS+JS console (no build step), YAML config,
SQLAlchemy (PostgreSQL), Docker + Kubernetes. ~5,200 LOC, 24 tests.

## License & IP
Proprietary — all rights reserved ([LICENSE](LICENSE)). Patent application in preparation on the
config-driven, LLM-updatable engine with protected safety invariants + physics-residual detection +
simulate-before-act response. "NERVE Cortex" and "NERVE" are trademarks of Sudheer Kumar.

**Trademarks & third‑party data.** All other vendor, product and protocol names are trademarks of their
respective owners, used nominatively (detection‑coverage description) with no affiliation or endorsement
implied — see [TRADEMARKS.md](TRADEMARKS.md) / [NOTICE](NOTICE). All committed telemetry is **synthetic**;
no third‑party packet captures are redistributed here — external corpora are referenced, not bundled, under
their own licenses — see [samples/PROVENANCE.md](samples/PROVENANCE.md).
