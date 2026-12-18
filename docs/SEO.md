# RAT Flea Cortex — SEO and Market Visibility Map

> Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).
> Purpose: make RAT Flea Cortex easy to find for buyers and defenders who search for OT security, ICS monitoring and OT SIEM/SOAR.

## 1. Who we target

| Audience | What they search for | What they need |
| --- | --- | --- |
| OT / ICS security leads | OT SIEM, ICS security platform, OT SOC, OT monitoring open source | A platform they can evaluate and self-host |
| SOC and blue teams | OT threat detection, ATT&CK for ICS, OT threat hunting, passive OT sensor | Proof of detection coverage and fast setup |
| Critical infrastructure operators | NERC CIP, IEC 62443, NIS2, TSA compliance evidence | Control mapping and evidence export |
| MSSPs and integrators | multi-tenant OT SIEM, air-gapped OT security, OT SOAR | Tenant isolation and on-premise deployment |
| Open-source developers | open source OT security, Modbus IDS, DNP3 detection, ICS SIEM GitHub | Code, docs, licence and contribution path |

## 2. Keyword map

### Primary keywords (high intent)

| Keyword | Intent | Target page | Title tag | Meta description |
| --- | --- | --- | --- | --- |
| open source OT SIEM | Evaluate | `README.md`, `docs/guide.html` | RAT Flea Cortex — Open-Source OT, IIoT and IoT SIEM + SOAR | Open-source OT SIEM and SOAR for critical infrastructure. 8 engines, 261 detections, 812 protocols, OT-safe response. Apache-2.0. |
| OT SOAR | Evaluate | `README.md`, `docs/PRODUCT_OVERVIEW.md` | OT-Safe SOAR — RAT Flea Cortex | OT-safe SOAR with safety tiers, simulate-before-act and a controller-write ban enforced in code. |
| ICS security platform | Evaluate | `docs/PRODUCT_OVERVIEW.md` | ICS Security Platform for IT, OT and IIoT — RAT Flea Cortex | Detect, correlate, investigate and respond across IT, OT and IIoT on one config-driven engine. |
| OT threat detection | Evaluate | `docs/DETECTION_VALIDATION.md` | OT Threat Detection and Validation — RAT Flea Cortex | 8 detection engines, 261 detections, physics-aware models and a validation lab that measures efficacy. |
| passive OT sensor | Evaluate | `docs/NERVE_PASSIVE_SENSOR_SPEC.md` | NERVE-PS Passive OT Sensor — RAT Flea Cortex | Read-only SPAN/TAP and PCAP sensor with continuous capture and disk store-and-forward. |

### Secondary keywords (solution and compliance intent)

| Keyword | Target page |
| --- | --- |
| OT segmentation assurance | `docs/SEGMENTATION.md` |
| ATT&CK for ICS coverage | `docs/DETECTION_VALIDATION.md`, `docs/guide.html` |
| NERC CIP compliance evidence | `docs/ENTERPRISE.md`, `docs/PRODUCT_DOCUMENT.md` |
| IEC 62443 monitoring | `docs/SEGMENTATION.md`, `docs/PRODUCT_DOCUMENT.md` |
| NIS2 OT security | `docs/ENTERPRISE.md` |
| air-gapped OT security | `docs/DEPLOYMENT.md`, `docs/DATA_SECURITY.md` |
| multi-tenant OT SIEM for MSSP | `docs/TENANT_ISOLATION.md` |
| OT threat intelligence STIX TAXII MISP | `docs/CONNECT_TELEMETRY.md`, `docs/PRODUCT_DOCUMENT.md` |
| Modbus, DNP3, IEC 104, S7comm, OPC UA detection | `README.md`, `config/engine/protocol_catalog.yaml` |
| OT security open source Apache 2.0 | `README.md`, `LICENSE` |

### Long-tail keywords (question intent)

| Question | Answer page |
| --- | --- |
| How to monitor OT network traffic without active probing? | `docs/NERVE_PASSIVE_SENSOR_SPEC.md` |
| How to respond to an OT incident without stopping the process? | `docs/AGENTIC_INVESTIGATION.md` |
| How to prove OT segmentation matches the design? | `docs/SEGMENTATION.md` |
| How to measure OT detection quality? | `docs/DETECTION_VALIDATION.md` |
| How to deploy an OT SIEM air-gapped? | `docs/DEPLOYMENT.md` |
| How to run an OT security pilot in 10 minutes? | `docs/GETTING_STARTED.md`, `docs/POC_RUNBOOK.md` |

## 3. GitHub repository SEO (apply in Settings)

| Field | Recommended value |
| --- | --- |
| **Description** | Open-source OT, IIoT and IoT SIEM + SOAR for critical infrastructure. 8 detection engines, 261 detections, 812 protocols, OT-safe response. Apache-2.0. |
| **Website** | `https://ratfleacyber.com` (or the Cortex product page when it exists) |
| **Social preview** | Upload `docs/assets/social-preview.png` (1280×640) |
| **Topics** | `ot-security`, `ics-security`, `iiot`, `iot-security`, `siem`, `soar`, `critical-infrastructure`, `industrial-cybersecurity`, `scada`, `modbus`, `dnp3`, `iec-104`, `iec-62443`, `nerc-cip`, `mitre-attack-ics`, `threat-detection`, `threat-intelligence`, `passive-sensor`, `fastapi`, `open-source` |

## 4. On-page SEO applied in this repository

- **README:** keyword-rich H1/H2 headings, descriptive alt text on every image, a plain-language overview, capability tables, quick start, and links to every key document.
- **Banner:** branded `docs/assets/banner.png` with product name, category and proof points.
- **Screenshots:** current RAT Flea Cortex console views in `docs/assets/screenshots/`, each with descriptive alt text.
- **Docs hub (`docs/guide.html`):** title, meta description, keywords, canonical URL, Open Graph and Twitter cards, and JSON-LD `SoftwareApplication` structured data.
- **Docs index (`docs/README.md`):** links every guide from one crawlable page.
- **Licence and trust:** `LICENSE`, `NOTICE`, `TRADEMARKS.md`, `SECURITY.md` and `CONTRIBUTING.md` support trust signals and marketplace indexing.

## 5. Content and launch plan

| Step | Action | Goal |
| --- | --- | --- |
| 1 | Set the GitHub description, topics, website and social preview. | Rank for GitHub topic and repository search. |
| 2 | Publish a release `v2.2.0` with release notes from `CHANGELOG.md`. | Release pages rank for version and feature queries. |
| 3 | Publish the docs hub at a stable URL (for example `cortex.ratfleacyber.com`). | Own the brand and keyword landing page. |
| 4 | Write one technical article per primary keyword (5 articles). | Capture high-intent search traffic. |
| 5 | Submit to open-source and OT security directories (Awesome OT Security, Awesome ICS Security, Product Hunt, Hacker News, r/OTSecurity, r/netsec). | Build backlinks and first users. |
| 6 | Publish a comparison page based on `docs/MARKET_POSITIONING.md`. | Capture "vs Dragos / Claroty / Nozomi" searches. |
| 7 | Add a short demo video and link it from the README and docs hub. | Raise conversion from search to trial. |

## 6. Measurement

| Metric | Tool | Target |
| --- | --- | --- |
| Repository views and clones | GitHub Insights → Traffic | Month-over-month growth |
| Search impressions and clicks | Google Search Console (docs site) | Top 10 for 3 primary keywords in 90 days |
| Referral sources | GitHub Insights → Traffic | At least 5 quality backlinks |
| Stars and forks | GitHub repository | Steady growth after launch posts |
| Docs to trial | UTM links on `ratfleacyber.com` | Track demo requests from docs |

## 7. Guardrails

- Do not claim "autonomous agentic AI" or "proven detections". Use the wording in `docs/CAPABILITY_STATUS.md`.
- Do not use competitor names in the repository description or topics. Use them only in nominative comparison content.
- Keep trademark use within `TRADEMARKS.md`.
