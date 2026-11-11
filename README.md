# NERVE Cortex™ — Proprietary OT + IIoT + IoT SIEM & SOAR

> © 2026 Sudheer Kumar. All rights reserved. Proprietary — see [`LICENSE`](LICENSE). Patent-pending.

NERVE Cortex is the detection-and-response product on the **NERVE platform**, sitting
beside **NERVE OT-ASM** (attack-surface management) and sharing one asset/exposure graph.
OT-ASM finds what is exposed; Cortex detects and stops what is being attacked.

This is a **product build**: a config-driven detection engine, a REST API, a self-service
plugin marketplace, and the console — all driven by one **proprietary configuration**
([`/config`](config)) that is the single source of truth. It runs in one command.

```
   person / nervectl / LLM
            │  POST /api/engine/update  (validated)
            ▼
┌───────────────────────┐   loads   ┌──────────────────────────────┐   JSON   ┌──────────────┐
│  /config  (YAML, the  │──────────▶│  NERVE engine (Python)        │─────────▶│ Console UI +  │
│  single source of     │  hot      │  parse→detect→correlate→      │  /api/*   │ REST clients  │
│  truth, proprietary)  │  reload   │  kill-chain + attack-path     │           │ (reads config)│
└───────────────────────┘           └──────────────────────────────┘           └──────────────┘
```

**Nothing the engine runs is hard-coded.** Rules, playbooks, connectors and scenarios all
live in `/config`. Change config — by hand, with `nervectl`, or an LLM via
`POST /api/engine/update` — and detection, response, the marketplace and the UI update
together. See [`docs/LLM_UPDATE.md`](docs/LLM_UPDATE.md).

## Quickstart

### Option A — Docker (recommended for a customer POC)
```bash
docker compose up --build
```
Then open:
- **Console:**  http://localhost:8000/
- **Live API demo:**  http://localhost:8000/app/api.html
- **API docs (OpenAPI):**  http://localhost:8000/api/docs

### Option B — Local Python
```bash
make install      # creates backend/.venv and installs deps
make run          # http://localhost:8000
# in another shell:
make test         # runs the engine test suite (6 tests)
```
or without make:
```bash
cd backend && python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

## Configuration & engine control (proprietary, config-driven)

Everything the engine runs lives in [`/config`](config) as proprietary YAML. Control it with
`nervectl` or the API — no code change, no redeploy:

```bash
cd backend
./nervectl status        # product, rule/plugin/scenario counts, feature flags, safety
./nervectl validate      # schema-check the whole config
./nervectl add-rule my_rule.json   # validated → persisted → hot-loaded into the engine
./nervectl reload
```

- **Single source of truth:** `config/nerve.config.yaml` + `engine/`, `connectors/`,
  `scenarios/`, `compliance/`. The console renders branding, feature flags and the
  marketplace from it via `GET /api/config`.
- **LLM/automation hook:** `POST /api/engine/update` validates and hot-loads a change —
  so an LLM can extend NERVE by editing config. See [`docs/LLM_UPDATE.md`](docs/LLM_UPDATE.md).
- **Safety is protected:** `safety.controller_write: forbidden` and `max_autonomous_tier`
  cannot be weakened by any update, including an LLM's.

## What it does

- **6 detection engines, 62 rules** mapped to **MITRE ATT&CK for ICS v19** and **IEC 62443-3-3**:
  Protocol semantics, Process physics, Behavioural baseline, Boundary/access, Kill-chain
  sequence, and **IIoT/IoT** (MQTT, exposed devices).
- **Correlation** into incidents on a shared-entity graph, scored by asset criticality and
  **exposure context** (internet-exposed / KEV) from the NERVE graph.
- **ICS Cyber Kill Chain** mapping (two-stage) and a **Purdue-layered attack path** per incident.
- **Compliance posture** across SOC 2 Type 2 (TSC), IEC 62443, NERC CIP, NIST CSF 2.0, NIS2 and more.
- **Reports** (executive / compliance / incidents) as JSON, Markdown or CSV.
- **Reflex Hyperautomation** (Torq-class, OT-safe): event-driven workflows, a multi-agent AI SOC, 40+ integration catalog, cases and human-in-the-loop approvals with safety tiers.
- **6 demo scenarios** (water intrusion, energy IEC-104 breaker attack, oil & gas SIS tampering, manufacturing ransomware, water dosing, IIoT botnet) — switch in the console or via `POST /api/scenario/{key}`; each lights up a different rule set.
- **Interactive workflow builder** and detection-bound workflows that visibly trigger per scenario.
- **Cortex Copilot** — a grounded natural-language Q&A over the live analysis, wired both into the
  console chat box and the backend `POST /api/ask`, plus a proactive **"suggested next action"**
  (tiered, approval-aware) on every incident.
- **AI Intelligence center** (console `AI Intelligence` tab) — the differentiating AI layer:
  - **Predictive attack forecasting** — projects the adversary's likely next tactic, target and
    time-to-impact from the live kill chain (also surfaced inline on each incident).
  - **Explainable model intelligence / MLOps** — a model registry with precision/recall, drift
    status and a human-feedback retraining loop (no black box, air-gap capable).
  - **AI exposure prioritization (CTEM)** — a remediation queue ranked by exploitability ×
    criticality × live exposure, with predicted risk reduction per fix.
  - **AI detection-engineering copilot** — drafts new detections for ATT&CK-for-ICS coverage gaps,
    mapped to IEC 62443, ready to review and deploy (simulated).
- **Full platform surface** (console) — the pillars a single OT/IIoT/IoT SIEM+SOAR needs, benchmarked
  against Splunk, Microsoft Sentinel, Nozomi, Claroty and Armis:
  - **Data & ingestion** — one normalized pipeline for IT/OT/IIoT/cloud, 14 protocol parsers,
    hot/warm/cold/WORM retention, EPS and source health.
  - **Vulnerability & exposure management** — CVEs prioritized by KEV + EPSS + reachability +
    criticality (not raw CVSS), each with a compensating control / virtual patch for un-patchable OT.
  - **Zones & segmentation** — Purdue zones, approved conduits, and live segmentation-violation detection.
  - **Secure remote access** — brokered, just-in-time, MFA'd, fully recorded OT vendor sessions with
    human approval for anything touching a controller.
  - **Threat intelligence** — OT threat-actor tracking and IoC feeds matched against live assets.
  - **Integrations — plugin marketplace** — 30+ connectors (SIEM/log telemetry, OT sensors, EDR,
    identity, ITSM/incident management, GRC, threat intel, cloud) as built-in plugins with one-click
    Connect/onboard, two-way (bi-directional) sync where relevant, and an SDK path to build your own.
  - **6 demo scenarios** including **Rail — IEC-104 signalling & points manipulation**.
  - **Why NERVE** — proprietary single-platform positioning with a capability matrix vs the five named products.
- **CISO dashboard** (console `Reports` tab) — board-ready posture: cyber risk index with trend,
  business value at risk ($ ALE) and Cortex mitigation, MTTD/MTTR, NIST CSF 2.0 program-maturity
  radar, top risk register and a board narrative — alongside the exportable detailed reports and
  scheduled PDF/CSV exports.
- The full **demo console** (`frontend/index.html`) with command center, sector packs,
  ATT&CK navigator, Reflex SOAR, ITSM and scheduled exports.

## Repository layout
```
nerve-cortex/
├── README.md
├── LICENSE                     # proprietary
├── docker-compose.yml          # one-command stack (config live-mounted)
├── Makefile
├── config/                     # ★ PROPRIETARY — single source of truth
│   ├── nerve.config.yaml       #   product, branding, engine, safety, flags, update policy
│   ├── engine/rules.yaml       #   detection rules (62)
│   ├── engine/playbooks.yaml   #   Reflex playbooks + safety tiers
│   ├── connectors/plugins.yaml #   plugin marketplace catalog (30+)
│   ├── scenarios/scenarios.yaml#   demo/replay scenarios (incl. Rail IEC-104)
│   ├── compliance/frameworks.yaml
│   └── README.md
├── backend/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── nervectl                # engine-control CLI (status/validate/add-rule/reload)
│   ├── app/
│   │   ├── main.py             # FastAPI routes + static UI + config/engine endpoints
│   │   ├── nerve_config.py     # config loader / hot-reload / validated update
│   │   ├── schema.py           # pydantic validation for every config change
│   │   ├── engine.py           # parse → detect → correlate → kill chain → attack path
│   │   ├── data.py             # asset graph; rules/playbooks/… sourced from /config
│   │   ├── agent.py            # Cortex Copilot
│   │   └── reports.py          # report builders (json/md/csv)
│   └── tests/test_engine.py    # pytest (14 tests, incl. config + LLM-update)
├── frontend/
│   ├── index.html              # console (reads /api/config; standalone fallback)
│   └── api.html
├── sample_data/
└── docs/
    ├── LLM_UPDATE.md           # how people / nervectl / an LLM update the engine
    ├── POC_RUNBOOK.md · ARCHITECTURE.md · API_REFERENCE.md · CUSTOMER_SETUP.md · DEPLOYMENT.md
```

## Status & disclaimers
This is a POC for demonstration and evaluation. The AI agent narratives in the console are
deterministic stand-ins, and the framework control mappings are reference targets to validate
with a qualified assessor. See `docs/` for the production architecture and roadmap.
