# RAT Flea Cortex™ — Documentation

> Community Edition · © 2026 Sudheer Kumar · Apache-2.0

**Setting it up for the first time? → [GETTING_STARTED.md](GETTING_STARTED.md)** —
the front-door walkthrough (install, first login, hardening, deploy).

Start with the **[Product Overview](PRODUCT_OVERVIEW.md)** (2 pages) or the full
**[Product & Technical Document](PRODUCT_DOCUMENT.md)**.

### Product
| Doc | For |
|---|---|
| [PRODUCT_OVERVIEW.md](PRODUCT_OVERVIEW.md) | Executives / evaluators — the 2-page story |
| [PRODUCT_DOCUMENT.md](PRODUCT_DOCUMENT.md) | Everything: architecture, invention, capabilities, source, requirements, data security |
| [PATENT_PACKAGE.md](PATENT_PACKAGE.md) | **Complete filing package** — specification, claims, abstract, drawings, declarations, checklist |
| [PATENT_FILING_GUIDE.md](PATENT_FILING_GUIDE.md) | Where & how to file online (India / US / PCT), forms, fees, Section 3(k) strategy |
| [PATENT_DISCLOSURE.md](PATENT_DISCLOSURE.md) | Invention disclosure for patent counsel (claims, enablement, source map) |
| PDFs | `NERVE_Cortex_Patent_Package.pdf` · `NERVE_Cortex_Patent_Disclosure.pdf` (filing-ready) |
| [img/architecture.png](img/architecture.png) · [img/method-flow.png](img/method-flow.png) | Architecture (FIG.1) & core method flow (FIG.2) diagrams |

### Architecture & engineering
| Doc | For |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | System design & data flow |
| [TELEMETRY_SCHEMA.md](TELEMETRY_SCHEMA.md) | Normalized event schema — the field contract a parser is wired against |
| [BASELINING.md](BASELINING.md) | Learned baselines & windowed-threshold calibration (onboarding) |
| [SEGMENTATION.md](SEGMENTATION.md) | Segmentation Assurance (Intent × Permitted × Observed) |
| [STORAGE.md](STORAGE.md) | Persistence tier (memory / PostgreSQL / OpenSearch) |
| [API_REFERENCE.md](API_REFERENCE.md) | REST API |
| [LLM_UPDATE.md](LLM_UPDATE.md) | Config-driven engine updates (person / CLI / LLM) |
| [NERVE_PASSIVE_SENSOR_SPEC.md](NERVE_PASSIVE_SENSOR_SPEC.md) | Native passive sensor (NERVE-PS) |
| [../samples/README.md](../samples/README.md) | Telemetry corpus (normal + attack traces) |

### Security
| Doc | For |
|---|---|
| [../SECURITY.md](../SECURITY.md) | Security policy & hardening checklist |
| [DATA_SECURITY.md](DATA_SECURITY.md) | Data classes, storage, encryption, residency, AI isolation |

### Deployment & operations
| Doc | For |
|---|---|
| [DEPLOYMENT.md](DEPLOYMENT.md) · [../deploy/README.md](../deploy/README.md) | Production (Docker / Kubernetes / air-gapped) |
| [CUSTOMER_SETUP.md](CUSTOMER_SETUP.md) | Per-customer configuration |
| [INSTALL_SOP.md](INSTALL_SOP.md) | Step-by-step install SOP |
| [DEMO_SOP.md](DEMO_SOP.md) | Customer demo runbook |
| [POC_RUNBOOK.md](POC_RUNBOOK.md) | PoC engagement runbook |

### Program
| Doc | For |
|---|---|
| [../ROADMAP.md](../ROADMAP.md) | Direction |
| [../CHANGELOG.md](../CHANGELOG.md) | Version history |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Working in this repository |
