<div align="center">
  <img src="docs/assets/banner.png" alt="RAT Flea Cortex — open-source OT, IIoT and IoT SIEM + SOAR by RAT Flea Cyber" width="100%">
</div>

<div align="center">

**Detect, correlate, decide and respond safely on one config-driven engine.**

Open-source OT · IIoT · IoT SIEM + SOAR for critical infrastructure by [RAT Flea Cyber](https://ratfleacyber.com). Eight detection engines, 261 detections, 812 recognized protocols and an OT-safe response layer with safety invariants enforced in code.

[![CI](https://github.com/sudheerkumard/ratflea-cortex/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sudheerkumard/ratflea-cortex/actions/workflows/ci.yml)
[![Product family](https://img.shields.io/badge/RAT_FLEA_CYBER-CORTEX-0b5fa5?style=for-the-badge&labelColor=0c1218)](https://ratfleacyber.com)
[![Release](https://img.shields.io/badge/RELEASE-v2.2.0-0b5fa5?style=for-the-badge&labelColor=0c1218)](CHANGELOG.md)
[![Licence](https://img.shields.io/badge/LICENSE-Apache--2.0-0b5fa5?style=for-the-badge&labelColor=0c1218)](LICENSE)
[![Security policy](https://img.shields.io/badge/SECURITY-POLICY-0b5fa5?style=for-the-badge&labelColor=0c1218)](SECURITY.md)

[![Python](https://img.shields.io/badge/Python-3.12-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=python&logoColor=white)](backend/requirements.txt)
[![FastAPI](https://img.shields.io/badge/FastAPI-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=fastapi&logoColor=white)](backend/app/main.py)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=postgresql&logoColor=white)](docs/STORAGE.md)
[![OpenSearch](https://img.shields.io/badge/OpenSearch-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=opensearch&logoColor=white)](docs/STORAGE.md)
[![Docker](https://img.shields.io/badge/Docker-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=docker&logoColor=white)](docker-compose.yml)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=kubernetes&logoColor=white)](deploy/kubernetes/nerve-cortex.yaml)

[Overview](#overview) · [Screens](#screens) · [Capabilities](#capabilities) · [Architecture](#architecture) · [Quick start](#quick-start) · [Deployment](#deployment) · [Security model](#security-model) · [Documentation](#documentation)

</div>

---

## Overview

**RAT Flea Cortex** is a single platform that secures **IT, OT and IIoT/IoT** together. It reads OT protocols down to the process variable, detects with eight engines (including a physics/process-aware engine), correlates weak signals into incidents, investigates them with a deterministic, evidence-grounded copilot, and responds near a live process without endangering it.

This repository is the **Community Edition**, licensed under **Apache-2.0**. Run it, self-host it, extend it and ship it in your own stack.

| Principle | How the platform enforces it |
| --- | --- |
| **Safety invariants in code** | The controller-write ban and the autonomy ceiling are enforced in code, outside any model or config update. Tests in `backend/tests/test_invariants.py` protect them. |
| **Config-driven engine** | Detection, response, connectors and UI come from one schema-validated configuration. A new detection is a config change, not a code release. |
| **Physics-aware detection** | Rate-of-change, cross-tag interlock, safety-trip tamper and flatline models flag protocol-valid but physically implausible commands. |
| **OT-safe response** | Every process-adjacent action is simulated before it acts. Safety tiers 0–3 limit what can run automatically. |
| **Air-gapped by default** | Local AI, offline feeds and no calls to external services. All data stays in your environment. |
| **Honest capability status** | Every headline capability is marked implemented, validated, planned or commercial in [docs/CAPABILITY_STATUS.md](docs/CAPABILITY_STATUS.md). |

## Screens

<table>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/overview.png" alt="RAT Flea Cortex command center with OT and IoT alerts, incidents and site posture"><br><sub><b>Command center</b> · OT, IIoT and IoT alerts, incidents and site posture</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/incidents.png" alt="Incident queue with severity, affected assets and next response step"><br><sub><b>Incidents</b> · correlated incidents with severity, assets and next step</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/threat-intel.png" alt="Threat intelligence view with tracked ICS actors, indicators and matches on the local network"><br><sub><b>Threat intelligence</b> · tracked ICS actors, indicators and matches on your assets</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/coverage.png" alt="Coverage and efficacy view with ATT&amp;CK for ICS technique coverage and adversary playbook coverage"><br><sub><b>Coverage &amp; efficacy</b> · measured ATT&amp;CK for ICS and adversary playbook coverage</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/segmentation.png" alt="Segmentation assurance view comparing intended, permitted and observed network paths"><br><sub><b>Segmentation assurance</b> · Intent × Permitted × Observed path reconciliation</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/threat-hunting.png" alt="Threat hunting library with hypothesis-driven hunts mapped to ATT&amp;CK for ICS techniques"><br><sub><b>Threat hunting</b> · hypothesis-driven hunts mapped to ATT&amp;CK for ICS</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/onboarding.png" alt="Pilot onboarding view with five guided steps, sensor registration and readiness score"><br><sub><b>Pilot onboarding</b> · five checkable steps from install to live telemetry</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/compliance.png" alt="Compliance posture view with SOC 2, IEC 62443, NERC CIP, NIST, ISO 27001 and NIS2 control evidence"><br><sub><b>Compliance</b> · control register and auto-collected evidence across frameworks</sub></td>
  </tr>
</table>

## Capabilities

| Pillar | What ships |
| --- | --- |
| **Collection** | NERVE-PS passive sensor (PCAP and live capture, continuous pipeline, disk store-and-forward), sensor-agnostic adapters (Nozomi, Claroty, Dragos, CEF), streaming ingest |
| **Detection** | 8 engines, 261 detections, 81 ATT&CK-for-ICS techniques, physics-aware models, per-function-code and per-vendor rules, learned baselines |
| **Protocol coverage** | 812 recognized: 19 deep-DPI (function-code decode to process variables), 326 identified by port, ethertype or signature, 467 device and vendor profiles |
| **Threat intel** | STIX 2.x, TAXII 2.1 and MISP loaders, IoC matching, actor attribution, asset-aware advisory correlation (CISA KEV, ICS advisories) |
| **Investigation** | Deterministic, evidence-grounded copilot, six-agent investigation pipeline, predictive next move, natural-language hunting |
| **Response** | OT-safe SOAR, safety tiers 0–3, simulate-before-act, controller-write ban enforced in code |
| **Segmentation** | Intent × Permitted × Observed reconciliation, 8 firewall parsers, path trace to rule and line, drift detection, safe auto-cleanup |
| **Access** | Web GUI login, JWT sessions, four-role RBAC, OIDC SSO, scoped API keys, audited sign-in trail |
| **Data & platform** | Retained SIEM index (in-memory or OpenSearch), hot and cold tiered storage, PostgreSQL, tenant isolation, in-tenant AI, air-gapped ready |

### Community vs Enterprise

RAT Flea Cortex is **open-core**. Community is the full single-site platform in this repository. Enterprise adds scale, governance and integration on the same install — a licence switch, not a separate product. See [docs/ENTERPRISE.md](docs/ENTERPRISE.md).

| | **Community** (Apache-2.0) | **Enterprise** |
| --- | --- | --- |
| Detection engines, 261 detections, full ATT&CK-for-ICS | ✅ | ✅ |
| 812-protocol recognition catalog · NERVE-PS passive sensor | ✅ | ✅ |
| Investigation copilot · OT-safe response · Segmentation Assurance | ✅ | ✅ |
| Web GUI with login, 4-role RBAC, OIDC SSO | ✅ | ✅ |
| Tiered hot/cold storage · STIX/TAXII/MISP feeds · single-site compliance export | ✅ | ✅ |
| **Continuous Compliance & GRC** (NERC CIP incl. CIP-015-1, IEC 62443, NIS2, TSA, India CEA/CERT-In) | 🔒 | ✅ |
| **Central multi-site management** · HA · cross-site correlation · MSSP multi-tenancy | 🔒 | ✅ |
| **Private AI Copilot** (tenant-grounded, air-gapped local LLM) | 🔒 | ✅ |
| Threat-intel feed · SIEM/XDR bridge · privileged remote access · exposure and attack paths | 🔒 | ✅ |

Enterprise features are listed as locked teasers in the Community console. Enable them with `nervectl edition set Enterprise` when the Enterprise add-on is installed.

## What is new in 2.2

- **Retained SIEM index.** Searchable, multi-tenant event and alert history with a real query grammar. In-memory by default; OpenSearch for volume that survives restarts.
- **Tenant isolation at the application and storage layer.** Cross-tenant queries are refused. OpenSearch uses physical per-tenant indices with index-drop erasure.
- **NERVE-PS continuous capture and disk store-and-forward.** Bounded queue, constant memory, crash-safe FIFO spool that replays after a collector outage.
- **Detection validation lab.** Measures detection rate, false-positive rate, latency and ATT&CK-for-ICS coverage against a labelled corpus as a CI gate.
- **Agentic investigation pipeline.** Six agents with the controller-write ban enforced outside the LLM. Optional local LLM (vLLM, NVIDIA NIM, TGI, llama.cpp, LocalAI, LM Studio, Ollama).
- **Passive asset intelligence and asset-aware advisories.** Device type, role and vendor from protocol fingerprints; open intel ranked against your own discovered assets.

See [CHANGELOG.md](CHANGELOG.md) for the full history.

## Architecture

```mermaid
flowchart LR
    Src["OT · IIoT · IoT sources<br/>SPAN / TAP · PCAP · syslog · MQTT"] --> PS["NERVE-PS passive sensor<br/>decode · spool · forward"]
    PS --> API["FastAPI collector<br/>ingest · normalize"]
    Third["Third-party sensors<br/>Nozomi · Claroty · Dragos · CEF"] --> API
    API --> Engine["Config-driven engine<br/>8 engines · 261 detections · physics"]
    Engine --> Intel["Threat intel<br/>STIX · TAXII · MISP · CISA KEV"]
    Engine --> Store[("Retained SIEM<br/>OpenSearch or memory")]
    Engine --> Cold[("Cold archive<br/>S3 / MinIO / local")]
    Engine --> Agents["Investigation pipeline<br/>6 agents · safety policy"]
    Agents --> SOAR["OT-safe SOAR<br/>simulate · tiers 0–3"]
    Engine --> Console["Web console<br/>RBAC · OIDC SSO"]
    Config["Unified config<br/>schema-validated"] --> Engine
```

Full diagrams, data flow and component map: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/PRODUCT_DOCUMENT.md](docs/PRODUCT_DOCUMENT.md).

## Tech stack

| Layer | Technology |
| --- | --- |
| **Backend** | Python 3.12, FastAPI, Pydantic 2, PyJWT, SQLAlchemy 2, PyYAML |
| **Detection** | Config-driven YAML engine, 8 engines, 261 rules, physics models, learned baselines |
| **Console** | Single-page web console (`frontend/index.html`) with login page and embedded demo fallback |
| **Storage** | In-memory or OpenSearch SIEM index, PostgreSQL or SQLite, S3/MinIO or local cold archive |
| **Sensor** | NERVE-PS passive sensor CLI (`sensor/nerve-ps`), Scapy decode, continuous pipeline, disk spool |
| **Deployment** | Docker Compose, hardened production Compose with Caddy TLS, Kubernetes manifests, Keycloak SSO |
| **CI** | GitHub Actions: Python 3.12, dependency install, full pytest suite |

## Quick start

**Prerequisite:** Docker ([Docker Desktop](https://www.docker.com/products/docker-desktop/) on Windows or macOS, Docker Engine on Linux).

```bash
# 1. Get it
git clone https://github.com/sudheerkumard/ratflea-cortex.git
cd ratflea-cortex

# 2. Start it (builds, enables login, runs)
#    Windows (PowerShell):
powershell -ExecutionPolicy Bypass -File scripts\windows\start.ps1
#    macOS / Linux:
./scripts/start.sh

# 3. Open http://localhost:8000  ->  sign in:  admin / Nerve@Admin#2026
# 4. Change the password:
docker compose exec cortex python nervectl user passwd admin
```

Full walkthrough: [First-time setup guide](docs/GETTING_STARTED.md) (5 steps, about 10 minutes).

Variations: add `-Sso` or `--sso` for bundled Keycloak SSO; add `-Demo` or `--demo` for a no-login demo. See [production TLS + PostgreSQL + Kubernetes](deploy/README.md) and [SSO / OIDC setup](docs/AUTHENTICATION.md).

### Local development

```bash
cd backend
pip install -r requirements.txt
python -m pytest -q
uvicorn app.main:app --reload --port 8000
```

## Deployment

```bash
# Hardened single host: Caddy TLS + PostgreSQL + API
docker compose -f deploy/docker-compose.prod.yml up -d

# Kubernetes
kubectl apply -f deploy/kubernetes/nerve-cortex.yaml
```

Set a strong `NERVE_JWT_SECRET`, keep `NERVE_AUTH_ENABLED=true` and `NERVE_DEMO_LOGIN=false` in production, and rotate the seeded demo passwords. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and [deploy/README.md](deploy/README.md).

## Repository layout

```
backend/      FastAPI app, 8 engines, auth, SIEM index, CLI (nervectl), tests, validation lab
config/       unified configuration (single source of truth) and engine content
frontend/     web console (index.html), login page (login.html) and brand assets
sensor/       NERVE-PS passive sensor CLI
deploy/       production Compose, Kubernetes manifests, Caddy TLS, Keycloak SSO
docs/         architecture, whitepaper, API, auth, deployment, security, market positioning
samples/      synthetic telemetry corpus and PCAP validation harness
```

## Security model

- The controller-write ban and autonomy ceiling are enforced in code, not in policy or prompts.
- JWT sessions, PBKDF2-hashed credentials, four-role RBAC, per-account lockout and an audited sign-in trail.
- Optional OIDC single sign-on (Entra ID, Okta, Keycloak). Service accounts use scoped API keys.
- Tenant isolation is enforced in the application layer; OpenSearch adds physical per-tenant indices.
- All data stays in your environment. Local AI and offline feeds work air-gapped.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Tests

```bash
cd backend
pip install -r requirements.txt
python -m pytest -q          # 247 tests
```

The detection validation lab runs as a CI gate: `python -m pytest -q validation` or see [docs/DETECTION_VALIDATION.md](docs/DETECTION_VALIDATION.md).

## Documentation

| Document | Contents |
| --- | --- |
| [Documentation index](docs/README.md) | All guides, organized by journey: evaluate, install, connect, operate, deploy, secure. |
| [Getting started](docs/GETTING_STARTED.md) | First-time setup for Community and Enterprise. |
| [Architecture](docs/ARCHITECTURE.md) | System design, data flow and component map. |
| [Capability status](docs/CAPABILITY_STATUS.md) | Authoritative status of every headline capability. |
| [Connect telemetry](docs/CONNECT_TELEMETRY.md) | How to bring your own OT telemetry into Cortex. |
| [Passive sensor](docs/NERVE_PASSIVE_SENSOR_SPEC.md) | NERVE-PS specification and sensor pipeline. |
| [Segmentation assurance](docs/SEGMENTATION.md) | Intent × Permitted × Observed reconciliation. |
| [Detection validation](docs/DETECTION_VALIDATION.md) | How detection efficacy is measured. |
| [Market positioning](docs/MARKET_POSITIONING.md) | Honest 2026 comparison with the OT security market. |
| [Enterprise edition](docs/ENTERPRISE.md) | What Enterprise adds and how to enable it. |

## Contributing

Contributions are welcome: detections, protocol coverage, parsers, bug fixes, docs and tests. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Sign off each commit with the Developer Certificate of Origin (`git commit -s`). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence & trademarks

Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE). "RAT Flea", "RAT Flea Cortex" and the flea mark are trademarks of Sudheer Kumar; the licence does not grant trademark rights — see [TRADEMARKS.md](TRADEMARKS.md).

## RAT Flea Cyber product family

This project is one part of the RAT Flea Cyber family. Use the other products with it.

| Product | What it does | Repository |
| --- | --- | --- |
| **RAT Flea Cortex** | OT, IIoT and IoT SIEM + SOAR. Detects and responds safely near live processes. | [ratflea-cortex](https://github.com/sudheerkumard/ratflea-cortex) |
| **RAT Flea DevSec** | DevSecOps and cloud-native application protection. 17 engines, from code to runtime. | [nervve-devsecops](https://github.com/sudheerkumard/nervve-devsecops) |
| **RAT Flea PenTest** | Authorised penetration testing. Scope-gated testing, evidence-based validation and reports. | [Rat-Flea-PenTest](https://github.com/sudheerkumard/Rat-Flea-PenTest) |
| **All products** | Product hub, profile and contact. | [sudheerkumard](https://github.com/sudheerkumard/sudheerkumard) |

**How the family connects:** DevSec finds risk in code and cloud. PenTest proves the risk with evidence. Cortex detects and responds in OT, IIoT and IoT. Each product shares one asset inventory and one risk score.

---

<div align="center">

**RAT Flea Cortex** · Part of the **RAT Flea Cyber** product family · [ratfleacyber.com](https://ratfleacyber.com)

![RAT Flea Cyber](https://img.shields.io/badge/RAT_FLEA_CYBER-PRODUCT_FAMILY-0b5fa5?style=flat-square&labelColor=0c1218)

© 2026 Sudheer Kumar · RAT Flea Cortex Community edition, licensed under the Apache License 2.0.

</div>
