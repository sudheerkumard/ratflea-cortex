<div align="center">

<img src="frontend/assets/ratflea-logo-on-light.svg#gh-light-mode-only" alt="RAT Flea Cortex" height="64">
<img src="frontend/assets/ratflea-logo-on-dark.svg#gh-dark-mode-only" alt="RAT Flea Cortex" height="64">

# RAT Flea Cortex™

### Open-source OT · IIoT · IoT SIEM + SOAR for critical infrastructure

**Detect · correlate · decide · respond — safely — on one config-driven engine.**

[![License](https://img.shields.io/badge/license-Apache--2.0-18A689.svg)](LICENSE)
[![Edition](https://img.shields.io/badge/edition-Community-0B2A4A.svg)](#community-vs-enterprise)
[![Tests](https://img.shields.io/badge/tests-165%20passing-18A689.svg)](#development)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-18A689.svg)](CONTRIBUTING.md)

Part of the **RAT Flea** security product line, alongside **RAT Flea DevSec**.

</div>

---

RAT Flea Cortex is a single platform that secures **IT, OT and IIoT/IoT** together. It reads OT protocols
down to the process variable, detects with **eight engines** (including a **physics/process-aware** engine),
correlates weak signals into real incidents, investigates them with a **deterministic, evidence-grounded
investigation copilot** (an optional local-LLM / agentic layer is on the roadmap — see
[`docs/CAPABILITY_STATUS.md`](docs/CAPABILITY_STATUS.md)), and — uniquely — can **respond near a live
process without endangering it**. The whole engine is driven by a
unified, schema-validated configuration that a human, the `nervectl` CLI, or an AI can update, under
**safety invariants that no update can weaken** (the controller-write ban is enforced in code, not policy).

This repository is the **Community Edition**, licensed under **Apache-2.0**. Run it, self-host it, extend it,
and ship it in your own stack.

## Community vs Enterprise

RAT Flea Cortex is **open-core**: Community is the full single-site platform (this repo,
Apache-2.0); Enterprise adds scale, governance and integration **on the same install** —
a licence switch, not a separate product. See [`docs/ENTERPRISE.md`](docs/ENTERPRISE.md).

![Editions (open-core)](docs/img/editions-architecture.png)

| | **Community** (Apache-2.0) | **Enterprise** |
|---|---|---|
| Detection engines, 261 detections, full ATT&CK-for-ICS | ✅ | ✅ |
| 812-protocol recognition catalog · NERVE-PS passive sensor | ✅ | ✅ |
| Investigation copilot (deterministic today; LLM/agentic layer on the roadmap) · OT-safe response · Segmentation Assurance | ✅ | ✅ |
| Web GUI with login, 4-role RBAC, OIDC SSO | ✅ | ✅ |
| Tiered hot/cold storage · STIX/TAXII/MISP feeds · single-site compliance export | ✅ | ✅ |
| **Continuous Compliance & GRC** (NERC CIP incl. CIP-015-1, IEC 62443, NIS2, TSA, India CEA/CERT-In) | 🔒 | ✅ |
| **Central multi-site management** · HA · cross-site correlation · MSSP multi-tenancy | 🔒 | ✅ |
| **Private AI Copilot** (tenant-grounded · air-gapped local LLM) | 🔒 | ✅ |
| Threat-intel feed · SIEM/XDR bridge · privileged remote access · exposure & attack paths | 🔒 | ✅ |

Community is fully functional for a single site. Enterprise features are **listed (locked)
in the Community console** so teams can see and preview the upgrade; enable them with
`nervectl edition set Enterprise` — no reinstall, same data and config.

## Quickstart

**Prerequisite:** Docker ([Docker Desktop](https://www.docker.com/products/docker-desktop/) on Windows/macOS, Docker Engine on Linux).

```bash
# 1. Get it
git clone https://github.com/sudheerkumard/ratflea-cortex.git
cd ratflea-cortex

# 2. Start it (builds, enables login, runs)
#    Windows (PowerShell):
powershell -ExecutionPolicy Bypass -File scripts\windows\start.ps1
#    macOS / Linux:
./scripts/start.sh

# 3. Open http://localhost:8000  →  sign in:  admin / Nerve@Admin#2026
# 4. Change the password:
docker compose exec cortex python nervectl user passwd admin
```

📘 **Full walkthrough: [First-Time Setup Guide →](docs/GETTING_STARTED.md)** (5 steps, ~10 minutes).

<sub>Variations: add `-Sso` / `--sso` for bundled Keycloak SSO · `-Demo` / `--demo` for a no-login demo ·
[production TLS + PostgreSQL + Kubernetes](deploy/README.md) · [SSO / OIDC setup](docs/AUTHENTICATION.md).</sub>

## Web GUI & authentication

A production sign-in gates the console: **JWT sessions**, PBKDF2-hashed credentials, four least-privilege
roles (`viewer < analyst < responder < admin`), per-account lockout, an audited sign-in trail, and optional
**OIDC single sign-on** (Entra ID, Okta, Keycloak). Service accounts use scoped API keys. The console at `/`
redirects to `/login` when auth is on; the demo build runs open and read-only.

## Capabilities at a glance

| Pillar | What ships |
|---|---|
| **Collection** | NERVE-PS passive sensor (PCAP + live capture today; mTLS uplink, store-and-forward, fleet mgmt and appliance hardening on the roadmap — see [`docs/CAPABILITY_STATUS.md`](docs/CAPABILITY_STATUS.md)), sensor-agnostic adapters, streaming ingest |
| **Detection** | 8 engines, 261 detections, ATT&CK-for-ICS mapped, physics-aware, per-function-code & per-vendor (efficacy measured by the validation harness, not asserted by count) |
| **Threat intel** | STIX 2.x / TAXII 2.1 / MISP loaders, IoC matching, actor attribution |
| **Investigation** | Deterministic, evidence-grounded copilot + predictive next-move / time-to-impact + natural-language hunting (LLM/agentic layer on the roadmap) |
| **Response** | OT-safe SOAR, safety tiers 0–3, simulate-before-act, protected safety invariants |
| **Segmentation** | Intent × Permitted × Observed, 8 firewall parsers, drift, live timeline |
| **Access** | Web-GUI login, RBAC, OIDC SSO, API keys, compliance evidence export |
| **Data & platform** | Hot search + object-store cold tiering, PostgreSQL/OpenSearch, in-tenant AI, air-gapped-ready |

See the architecture figure in **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

## Documentation

Full index: **[docs/README.md](docs/README.md)** — organized by journey (evaluate → install →
connect → operate → deploy → secure). Honest per-capability status:
**[docs/CAPABILITY_STATUS.md](docs/CAPABILITY_STATUS.md)** (the authoritative source when docs disagree).

- **[First-time setup guide](docs/GETTING_STARTED.md)** — the front-door walkthrough (both editions, with diagrams)
- **[Enterprise edition](docs/ENTERPRISE.md)** — what it adds, how to enable it
- [Architecture](docs/ARCHITECTURE.md) · [Product overview](docs/PRODUCT_OVERVIEW.md) · [Whitepaper](docs/WHITEPAPER.md)
- [Authentication & roles](docs/AUTHENTICATION.md) · [API reference](docs/API_REFERENCE.md) · [Storage](docs/STORAGE.md)
- [Connect telemetry](docs/CONNECT_TELEMETRY.md) · [Passive sensor](docs/NERVE_PASSIVE_SENSOR_SPEC.md) · [Sensor pipeline](docs/SENSOR_PIPELINE.md) · [Streaming](docs/STREAMING.md)
- [Detection validation](docs/DETECTION_VALIDATION.md) · [Agentic investigation](docs/AGENTIC_INVESTIGATION.md) · [Early warning](docs/EARLY_WARNING.md) · [Segmentation](docs/SEGMENTATION.md)
- [Deployment](docs/DEPLOYMENT.md) · [Tenant isolation (MSSP)](docs/TENANT_ISOLATION.md) · [Data security](docs/DATA_SECURITY.md) · [Market positioning](docs/MARKET_POSITIONING.md)

## Repository layout

```
backend/      FastAPI app, engines, auth, CLI (nervectl), tests
config/       unified configuration (the single source of truth) + engine content
frontend/     web GUI — console (index.html) + login (login.html) + brand assets
sensor/       NERVE-PS passive sensor CLI
deploy/       docker-compose.prod.yml, Kubernetes manifests, TLS (Caddy)
docs/         architecture, whitepaper, API, auth, deployment, security
samples/      synthetic telemetry + PCAP validation harness
```

## Development

```bash
cd backend && pip install -r requirements.txt && python -m pytest -q   # 247 tests
```

Contributions are welcome — see **[CONTRIBUTING.md](CONTRIBUTING.md)** and our
**[Code of Conduct](CODE_OF_CONDUCT.md)**. Please report vulnerabilities per **[SECURITY.md](SECURITY.md)**.

## License & trademarks

Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
"RAT Flea", "RAT Flea Cortex" and the flea mark are trademarks of Sudheer Kumar; the license does not grant
trademark rights — see [TRADEMARKS.md](TRADEMARKS.md).

© 2026 Sudheer Kumar. Built for defenders of critical infrastructure.
