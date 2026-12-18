# RAT Flea Cortex™ — Documentation

> Open-core · Community Edition (Apache-2.0) + Enterprise add-on · © 2026 Sudheer Kumar
> An OT · IIoT · IoT **SIEM + SOAR** for critical infrastructure.

**New here?** → **[GETTING_STARTED.md](GETTING_STARTED.md)** — the front-door walkthrough for
**both editions** (install, first login, hardening, deploy), with architecture diagrams.

**What is actually built vs. planned?** → **[CAPABILITY_STATUS.md](CAPABILITY_STATUS.md)** is the
**authoritative, evidence-backed status** of every capability (implemented-&-tested / implemented-
not-validated / planned / commercial-only). When any other doc and this one disagree, trust
`CAPABILITY_STATUS.md`.

---

## The documentation journey

| Stage | Read |
|---|---|
| **1. Evaluate** | [PRODUCT_OVERVIEW.md](PRODUCT_OVERVIEW.md) → [PRODUCT_DOCUMENT.md](PRODUCT_DOCUMENT.md) → [WHITEPAPER.md](WHITEPAPER.md) |
| **2. Install** | [GETTING_STARTED.md](GETTING_STARTED.md) → [INSTALL_SOP.md](INSTALL_SOP.md) → [AUTHENTICATION.md](AUTHENTICATION.md) |
| **3. Connect telemetry** | [CONNECT_TELEMETRY.md](CONNECT_TELEMETRY.md) → [NERVE_PASSIVE_SENSOR_SPEC.md](NERVE_PASSIVE_SENSOR_SPEC.md) → [SENSOR_PIPELINE.md](SENSOR_PIPELINE.md) → [STREAMING.md](STREAMING.md) |
| **4. Operate (SOC)** | [EARLY_WARNING.md](EARLY_WARNING.md) · [SEGMENTATION.md](SEGMENTATION.md) · [AGENTIC_INVESTIGATION.md](AGENTIC_INVESTIGATION.md) · [BASELINING.md](BASELINING.md) |
| **5. Deploy to production** | [DEPLOYMENT.md](DEPLOYMENT.md) · [CUSTOMER_SETUP.md](CUSTOMER_SETUP.md) · [TENANT_ISOLATION.md](TENANT_ISOLATION.md) |
| **6. Secure & prove** | [../SECURITY.md](../SECURITY.md) · [DATA_SECURITY.md](DATA_SECURITY.md) · [DETECTION_VALIDATION.md](DETECTION_VALIDATION.md) |

---

## Product & evaluation
| Doc | For |
|---|---|
| [PRODUCT_OVERVIEW.md](PRODUCT_OVERVIEW.md) | Executives / evaluators — the 2-page story |
| [PRODUCT_DOCUMENT.md](PRODUCT_DOCUMENT.md) | Everything: architecture, capabilities, source, requirements, data security |
| [WHITEPAPER.md](WHITEPAPER.md) | The technical thesis — physics-aware, OT-safe, open-core |
| [MARKET_POSITIONING.md](MARKET_POSITIONING.md) | Where Cortex fits vs. the incumbents |
| [ENTERPRISE.md](ENTERPRISE.md) | Enterprise edition — what it adds, how to enable it |
| [ENTERPRISE_LEAPFROGS.md](ENTERPRISE_LEAPFROGS.md) | The advanced Enterprise modules in depth |
| [RAILWAY_BLUEPRINT.md](RAILWAY_BLUEPRINT.md) | Worked sector blueprint (rail operations) |
| [img/architecture.png](img/architecture.png) · [img/editions-architecture.png](img/editions-architecture.png) · [img/deployment-topology.png](img/deployment-topology.png) | Platform, editions & topology diagrams |

## Install, setup & authentication
| Doc | For |
|---|---|
| [GETTING_STARTED.md](GETTING_STARTED.md) | First-time setup for Community **and** Enterprise |
| [INSTALL_SOP.md](INSTALL_SOP.md) | Step-by-step install SOP |
| [CUSTOMER_SETUP.md](CUSTOMER_SETUP.md) | Per-customer configuration |
| [AUTHENTICATION.md](AUTHENTICATION.md) | Login, API keys, roles, tenant grants, SSO/OIDC |
| [DEMO_SOP.md](DEMO_SOP.md) · [POC_RUNBOOK.md](POC_RUNBOOK.md) | Demo runbook & PoC engagement runbook |

## Telemetry & the sensor
| Doc | For |
|---|---|
| [CONNECT_TELEMETRY.md](CONNECT_TELEMETRY.md) | How a customer gets their own telemetry into Cortex |
| [NERVE_PASSIVE_SENSOR_SPEC.md](NERVE_PASSIVE_SENSOR_SPEC.md) | Native passive sensor (NERVE-PS) spec |
| [SENSOR_PIPELINE.md](SENSOR_PIPELINE.md) | Continuous capture → bounded queue → disk store-and-forward |
| [STREAMING.md](STREAMING.md) | Streaming ingestion API |
| [TELEMETRY_SCHEMA.md](TELEMETRY_SCHEMA.md) | Normalized event schema — the parser field contract |
| [../samples/README.md](../samples/README.md) | Telemetry corpus (normal + attack traces) |

## Detection, analytics & AI
| Doc | For |
|---|---|
| [DETECTION_VALIDATION.md](DETECTION_VALIDATION.md) | The validation lab — TP/FP, latency, ATT&CK-ICS coverage (count ≠ efficacy) |
| [EARLY_WARNING.md](EARLY_WARNING.md) | Early-warning engine (curated open intel × your assets × consequence) |
| [SEGMENTATION.md](SEGMENTATION.md) | Segmentation Assurance (Intent × Permitted × Observed) |
| [AGENTIC_INVESTIGATION.md](AGENTIC_INVESTIGATION.md) | 6-agent pipeline; safety enforced **outside** the LLM; local-LLM optional |
| [BASELINING.md](BASELINING.md) | Learned baselines & windowed-threshold calibration |
| [LLM_UPDATE.md](LLM_UPDATE.md) | Config-driven engine updates (person / CLI / LLM) |

## Architecture & engineering
| Doc | For |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | System design & data flow |
| [API_REFERENCE.md](API_REFERENCE.md) | REST API |
| [STORAGE.md](STORAGE.md) | Persistence tier (memory / PostgreSQL / OpenSearch) |
| [TENANT_ISOLATION.md](TENANT_ISOLATION.md) | Multi-tenant isolation — application **and** storage layer (MSSP) |

## Deployment & operations
| Doc | For |
|---|---|
| [DEPLOYMENT.md](DEPLOYMENT.md) · [../deploy/README.md](../deploy/README.md) | Production (Docker / Kubernetes / air-gapped) |
| [CUSTOMER_SETUP.md](CUSTOMER_SETUP.md) | Per-customer configuration |

## Security & data
| Doc | For |
|---|---|
| [../SECURITY.md](../SECURITY.md) | Security policy & hardening checklist |
| [DATA_SECURITY.md](DATA_SECURITY.md) | Data classes, storage, encryption, residency, AI isolation |
| [TENANT_ISOLATION.md](TENANT_ISOLATION.md) | Tenant data separation & right-to-erasure |

## Status & honesty
| Doc | For |
|---|---|
| [CAPABILITY_STATUS.md](CAPABILITY_STATUS.md) | **Authoritative** per-capability status (4 tiers) |
| [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md) | Honest production-readiness status map |
| [DETECTION_VALIDATION.md](DETECTION_VALIDATION.md) | Evidence behind detection claims |

## Program & governance
| Doc | For |
|---|---|
| [../ROADMAP.md](../ROADMAP.md) | Direction |
| [../CHANGELOG.md](../CHANGELOG.md) | Version history |
| [SEO.md](SEO.md) | SEO and market visibility map (keywords, GitHub settings, launch plan) |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Working in this repository |
| [../CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) | Community standards |
| [../LICENSE](../LICENSE) · [../NOTICE](../NOTICE) · [../TRADEMARKS.md](../TRADEMARKS.md) | Apache-2.0 license, notices, trademarks |

---

_Rendered docs hub: [guide.html](guide.html). Everything here reflects the open-core Community build;
Enterprise-only modules are labelled as such and verified separately._
