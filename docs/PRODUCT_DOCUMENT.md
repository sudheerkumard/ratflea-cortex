# RAT Flea Cortex™ — Product & Technical Document

> **Community Edition · © 2026 Sudheer Kumar · Apache-2.0**
> Version 1.1 · Document owner: Sudheer Kumar (Security Architect) · Audience: customers, evaluators, deployment engineers.

RAT Flea Cortex is an open **OT / IIoT / IoT SIEM + SOAR** platform for critical-infrastructure
environments. It unifies detection, correlation, exposure management, agentic AI investigation and
**OT-safe automated response** on one config-driven engine — and it is built so that even an LLM
updating the configuration updates the live engine safely, within guardrails no update can weaken.

---

## 1. Executive summary
Operational-technology networks are now a board-level risk, yet most defenders run either an IT SIEM
that cannot read OT protocols or a passive OT monitor that only detects and notifies. RAT Flea Cortex is
a single platform that sees every domain (IT → process floor), detects with eight engines including a
**physics/process-aware** engine, correlates weak signals into real incidents, and — uniquely — can
**act** near a live process without endangering it. Its engine is driven entirely by a unified,
schema-validated configuration that a human, the `nervectl` CLI, or an AI can update, with
safety-critical invariants that are structurally impossible to weaken.

---

## 2. The problem we solve
- **Blind spots:** <10% of OT networks have meaningful monitoring; ~30% of incidents are first noticed by an operator, not a tool.
- **Two half-solutions:** IT SIEMs (Splunk, Sentinel) lack OT protocol depth and process awareness; OT monitors (Nozomi, Claroty, Dragos) detect but stop short of safe, automated response, unified SIEM, SOAR, compliance and a config-driven engine.
- **Unsafe automation:** generic SOAR can send a command that trips a process. OT needs response that is *proven safe first*.
- **Static engines:** rules are hard-coded in most products; tuning is slow and vendor-gated.
- **Rising threat:** 2026 ICS actors (VOLTZITE, BAUXITE, SANDWORM, and new groups AZURITE/PYROXENE/SYLVANITE) are mapping control loops toward disruption.

**RAT Flea Cortex solves all of this in one platform:** continuous detection across IT+OT+IIoT, correlation into
incidents, exposure prioritization, agentic investigation, OT-safe response, and compliance — with an
engine that is updatable as data, not code.

---

## 3. End-to-end architecture

![RAT Flea Cortex end-to-end architecture](./img/architecture.png)

*(Vector source: `docs/img/architecture.svg`.)*

**Layer walkthrough**

| # | Layer | What it contains | What it does |
|---|---|---|---|
| 1 | **Sources** | PLC, RTU, HMI, SCADA, SIS, OT sensors, IIoT/IoT, IT, cloud, 3rd-party tools | Captures telemetry from every domain |
| 2 | **Collection** | NERVE-PS passive sensor (SPAN/TAP/ERSPAN/broker tap), connector plugins | Owns the wire passively; stays sensor-agnostic (also ingests Nozomi/Claroty/Dragos) |
| 3 | **Ingestion & normalization** | 19 deep-DPI parsers + an 812-entry protocol recognition catalog (identification + device profiles), one-schema normalizer (OCSF/ECS-aligned), enrichment | Decodes OT protocols to process variables; one schema tagged with asset + exposure |
| 4 | **RAT Flea Cortex Engine** (config-driven) | 6 detection engines, correlation graph, ICS kill chain, OT-ASM exposure, ATT&CK-ICS coverage | Detects, correlates into incidents, scores by criticality, maps the attack path |
| 5 | **Agentic AI** | Autonomous investigation, predictive next-move, NLQ, threat-informed defense, explainable MLOps | Investigates on its own in-tenant; hands a person a decision |
| 6 | **OT-safe response (SOAR)** | Safety tiers 0–3, pre-action digital-twin simulation, controller-write ban, human-in-the-loop | Acts automatically only where it is safe |
| 7 | **Experience & API** | Console (30 views), CISO dashboard, reports, ITSM/GRC, REST API, audit | See, report, prove compliance, integrate two-way |

Two cross-cutting concerns wrap every layer: the **Open Config** (single source of truth,
schema-validated, LLM-updatable, with protected invariants) and **Data Security** (TLS, AES-256, RBAC,
in-tenant AI, residency, tamper-evident audit, retention).

---

## 4. The invention — how RAT Flea Cortex is different
These are the features that are **not found combined in any competing product**. The defensible novelty
is the *combination*, which is the subject of the patent filing:

1. **Config-driven, LLM-updatable engine with protected invariants.** Detection, response, connectors
   and scenarios live in one schema-validated config. A human, CLI, or AI can change it via
   `POST /api/engine/update`; the change is validated and hot-loaded — **but** fields such as
   `safety.controller_write` and `safety.max_autonomous_tier` are protected and the schema rejects any
   update that would weaken them. No competitor exposes a safely-updatable engine like this.
2. **Physics / process-aware detection (residual gate).** Beyond protocol and signature rules, RAT Flea Cortex
   evaluates whether a *protocol-valid* command is *physically* plausible for the process — catching
   attacks that look legitimate on the wire (e.g., FrostyGoop-style writes).
3. **Simulate-before-act response.** Every process-adjacent response is first modeled on a process
   digital-twin; a predicted safety violation blocks it. Generic SOAR cannot do this.
4. **OT-safe autonomy policy.** A hard controller-write ban + safety tiers + human-in-the-loop ≥ Tier 2,
   all protected in config. The agentic AI can never write to a controller.
5. **Coverage science.** A measured answer to "how much are we securing?" — ATT&CK-ICS %, active-adversary
   TTP %, and a capability matrix vs the market — computed live from the detection library.

> **Positioning note:** the competitive matrix in the console is RAT Flea Cortex's own assessment for evaluation,
> not a certified third-party benchmark.

---

## 5. Complete capabilities & features
**Detection & correlation:** 8 engines (Protocol, Physics, Baseline, Boundary, Sequence, IIoT/IoT, Intel, Identity) with windowed, sequence & baseline analytics,
261 detection rules (full ATT&CK-for-ICS, per-function-code + per-vendor), correlation entity graph, ICS Cyber Kill Chain, Purdue attack-path mapping,
exposure-weighted scoring, ATT&CK for ICS coverage.

**Console — 28 operational views**, grouped:
- *Monitor:* Command center, Live alerts (24/7), Incidents, ATT&CK map, Threat intel, Coverage & efficacy.
- *AI SOC:* Cortex AI (autonomous analyst), AI Intelligence, Hyperautomation.
- *Assets & exposure:* Asset inventory, Network map (Purdue topology), Vulnerabilities, Zones & segmentation, Secure access.
- *Hunt & detect:* Detections, Threat hunting, Search (+ natural-language query), Data & ingestion, Integrations (plugin marketplace).
- *Operate:* Collection & sensors, Tuning & baselines, SIEM health.
- *Govern:* Compliance, Reports (CISO dashboard), ITSM/GRC, Audit, Platform.

**AI & automation:** autonomous investigation timeline, predictive next-move + time-to-impact,
natural-language query, explainable MLOps, threat-informed defense, Reflex SOAR with OT-safety tiers,
pre-action simulation, hyperautomation workflows.

**Governance:** IEC 62443 & NERC CIP mapping, compliance automation, tamper-evident audit, RBAC,
exec/compliance/incident reporting (JSON/Markdown/CSV).

**Collection:** native NERVE-PS passive sensor (hardware/virtual/container), 33 connector plugins
(syslog, API, STIX/TAXII incl. CISA KEV & MITRE ATT&CK-ICS, ITSM, GRC, OT sensors).

---

## 6. Source code & technology
| Component | Language / tech | Size |
|---|---|---|
| Backend API & engine | **Python 3.12+**, FastAPI, Pydantic, Uvicorn, PyYAML | ~2,300 LOC (`backend/app/`) |
| Persistence | **SQLAlchemy** → PostgreSQL (`psycopg`), SQLite (dev), OpenSearch (optional) | `backend/app/store.py` |
| Console (frontend) | **Single-file HTML + CSS + vanilla JavaScript** (no framework, no build step) | ~2,100 LOC (`frontend/index.html`) |
| Unified config | **YAML** (schema-validated) | ~1,225 LOC (`config/`) |
| CLI | Python (`nervectl`) | — |
| Tests | pytest — **103 passing** (engine, segmentation, intel, physics, auth/RBAC, ops) | `backend/tests/` |
| Container | Docker (`python:3.12-slim`), Caddy (TLS), Kubernetes manifests | `backend/Dockerfile`, `deploy/` |

**Repository layout**
```
RAT Flea Cortex/
├─ backend/app/   main.py · engine.py · agent.py · reports.py · nerve_config.py · schema.py · security.py · data.py
├─ backend/       nervectl (CLI) · Dockerfile · requirements.txt · tests/ · certs/ · vendor/ (wheelhouse)
├─ config/        nerve.config.yaml + engine/ connectors/ scenarios/ compliance/   ← single source of truth
├─ frontend/      index.html (the console) · api.html
├─ deploy/        docker-compose.prod.yml · Caddyfile · kubernetes/ · README.md
├─ docs/          PRODUCT_DOCUMENT · ARCHITECTURE · API_REFERENCE · DEPLOYMENT · DATA_SECURITY · INSTALL_SOP · DEMO_SOP · …
├─ scripts/       run_local.sh · build_wheelhouse.sh
└─ docker-compose.yml · Makefile · LICENSE · SECURITY.md · README.md
```

**Design principle:** nothing is hard-coded in the engine. The backend loads `config/` at boot and the
console renders branding, feature flags and the plugin marketplace from `GET /api/config`. One config
edit updates detection, response, connectors and UI together.

**REST API** with OpenAPI at `/api/docs`. Key: `/api/health`, `/api/ready`, `/api/overview`,
`/api/incidents`, `/api/alerts`, `/api/assets`, `/api/search`, `/api/reports/{type}`, `/api/config`,
`/api/engine/update` (auth: admin), `/api/engine/reload` (auth: admin), `/api/ask` (auth: analyst), and
the persistence tier `/api/store/{health,incidents,alerts,events,audit}`.

---

## 7. System requirements
| Profile | vCPU | RAM | Disk | Notes |
|---|---|---|---|---|
| **Demo / PoC** (single container) | 2 | 4 GB | 5 GB | `docker compose up`; in-memory analysis state |
| **Production node** (per replica) | 2–4 | 2–4 GB | per data tier | 2+ replicas behind TLS; HPA to 6 |
| **NERVE-PS sensor** (reference appliance) | — | — | ≥72 h local buffer | ≥1 Gbps / ≥120k events/s; see `NERVE_PASSIVE_SENSOR_SPEC.md` |
| **Production datastore** (customer-provided) | — | — | sized to retention | Hot: OpenSearch/ClickHouse; archive: object store |

**Runtime:** Linux/amd64 (or arm64), Docker 24+ or Kubernetes 1.27+. No internet required at runtime;
offline/air-gapped builds supported via the wheelhouse. The console runs in any modern browser; it is
static and needs no server-side rendering.

**Deployment model & data tier:** the platform has a **pluggable persistence tier**
(`backend/app/store.py`): `memory` (default, demo/PoC), `sql` (**PostgreSQL** via SQLAlchemy; SQLite for
dev), or `opensearch`. It persists analysis snapshots + a tamper-evident audit trail, queryable at
`/api/store/*`, and falls back to memory if a backend is unreachable. For full production, connect real
sensors/log sources to the ingestion API and point `storage.backend` at PostgreSQL/OpenSearch — the
engine, config, APIs and console are unchanged. See `docs/STORAGE.md`.

---

## 8. Data security
Full detail in **`docs/DATA_SECURITY.md`**; summary here.

**What data RAT Flea Cortex handles**
| Class | Examples | Sensitivity |
|---|---|---|
| OT telemetry / process variables | Modbus/DNP3/IEC-104 values, setpoints, commands | Process data — minimal PII by nature |
| Asset inventory | device identity, vendor, firmware, Purdue level | Internal |
| Security findings | alerts, incidents, correlation, exposure | Confidential |
| Configuration | rules, playbooks, connectors, safety invariants | Restricted |
| Audit | immutable record of every change & action | Restricted |
| Operational accounts | API keys (hashed/env), RBAC roles | Restricted (secrets never in config) |

**Where data is stored:** **entirely within the customer's environment** — on-prem, in the customer's
private cloud/region, or air-gapped. RAT Flea Cortex is **not** a multi-tenant SaaS; there is no "phone home".
PoC uses in-memory state; production uses the customer's own datastore (hot search tier + cold archive).

**Protection**
- **In transit:** TLS 1.2+ terminated at the RAT Flea Cortex ingress (Caddy/Ingress); passive sensors uplink over mTLS, outbound-only, data-diode supported.
- **At rest:** AES-256 via the customer's volume/DB encryption; secrets via env/K8s Secret, never in config.
- **Access:** API-key/bearer auth with 4 RBAC roles (viewer, analyst, responder, admin); least privilege enforced on the API; security headers + request IDs on every response.
- **AI isolation:** models run **in-tenant**; telemetry is never sent out for training or to a third-party model. The agentic AI operates under the protected safety policy and can never write to a controller.
- **Residency & retention:** customer-controlled region; configurable retention (default 365 days hot) aligned to NERC CIP / NIS2 / IEC 62443 evidence rules.
- **Integrity:** tamper-evident (hash-chained) audit of every config change and response action; protected safety invariants cannot be weakened by any update, human or AI.

---

## 9. Safe deployment in a customer environment
Three models, all keeping data in-tenant (full steps in `deploy/README.md` and `docs/DEPLOYMENT.md`):
1. **Docker + TLS** (`deploy/docker-compose.prod.yml` + Caddy) — single plant server or PoC→prod. Auth on, non-root, read-only FS, config read-only, resource limits, healthcheck.
2. **Kubernetes** (`deploy/kubernetes/nerve-cortex.yaml`) — HA (2+ replicas, HPA), TLS Ingress, config as ConfigMap, keys as Secret, **default-deny egress NetworkPolicy** (nothing leaves the plant).
3. **Air-gapped** — offline wheelhouse build + internal-CA TLS; egress blocked by policy.

**Hardening checklist (ship with every deployment):** enable auth (`NERVE_AUTH_ENABLED=true`); set
real per-role API keys (`openssl rand -hex 24`); restrict CORS to the console origin; terminate TLS at
the edge; mount config read-only; run non-root with dropped capabilities; apply the egress NetworkPolicy;
keep the OT segment on passive collection only (NERVE-PS never transmits on the monitored segment).

---

## 10. APIs & integration
REST + OpenAPI (`/api/docs`). Inbound connectors ingest syslog, APIs, STIX/TAXII (CISA KEV, MITRE
ATT&CK-ICS), and third-party OT sensors; outbound integrations push to ITSM (ServiceNow/Jira) and GRC.
The plugin marketplace onboards a new tool as config — no code change. See `docs/API_REFERENCE.md`.

## 11. Compliance
Built-in mapping and reporting for **IEC 62443** and **NERC CIP**, with control status, gap tracking and
exportable evidence (JSON/Markdown/CSV). Audit is tamper-evident.

## 12. Roadmap
Native NERVE-PS sensor GA (phases in the sensor spec), persistent datastore adapters (OpenSearch/
ClickHouse), SSO/OIDC + SCIM, multi-site/MSSP tiering, expanded physics models per sector, and continued
threat-informed detection engineering driven by the coverage score.

## 13. Licensing & intellectual property
Apache-2.0 (see `LICENSE`). The config-driven, LLM-updatable
engine with protected safety invariants combined with physics-residual detection and simulate-before-act
OT-safe response. "RAT Flea Cortex" and "RAT Flea Cortex" are product marks of Sudheer Kumar.

---
*This document reflects build 1.1. Figures such as coverage percentages are computed live in the console
from the demo detection library and will differ with a customer's own data.*
