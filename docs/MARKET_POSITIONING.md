# RAT Flea Cortex™ — Market Positioning (2026)

> Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).
> _As of 2026-11-17 · Platform v1.10.0 · Author: Sudheer Kumar, Security Architect._
>
> An honest read of where RAT Flea Cortex stands against the OT/CPS security market **after** shipping
> the v1.9–1.10 capabilities (native passive sensor, live STIX/TAXII/MISP loaders, hot+cold tiered
> storage). Comparative statements are RAT Flea Cortex's own assessment from public 2026 sources, not
> certified third-party benchmarks. Competitor names are used nominatively; no affiliation is implied.

## 1. The market in 2026

Gartner now frames this category as **CPS Protection Platforms** (cyber-physical systems), not "OT
SIEM." The recognised leaders are visibility-first platforms that discover assets passively and lean
on an external SIEM/SOAR for response:

| Vendor | Core identity (2026) | Response model | Notable |
|---|---|---|---|
| **Dragos** | Deepest ICS threat intelligence (WorldView, ~26 tracked groups, OT Watch managed service) | Contextual detections + playbooks; containment via integrations | Passive, 1,000+ protocols; Accenture now majority owner |
| **Claroty** | Broadest XIoT scope (OT/IoT/BMS/medical); Team82 research; strong VM/OEM ties | Enforcement needs a separate layer | Passive + "Safe Queries" active discovery |
| **Nozomi** | Deployment flexibility + SIEM-friendliness (Splunk/Sentinel/QRadar); Vantage cloud; Arc endpoints | Mostly visibility-first; Arc adds some automated response | Guardian Air wireless; Mitsubishi ownership |
| **Microsoft Defender for IoT** | Sentinel-native; ~300 protocols; free tier to 1,000 devices | Native Sentinel/XDR SOAR | Strongest inside the Microsoft ecosystem |
| **Tenable OT** | Exposure/vulnerability management + compliance mapping | Opens Jira/ServiceNow, updates firewalls | Safe active queries; air-gap support |
| **Armis** | Agentless converged IT/OT/IoT asset intelligence | ServiceNow-centric | Less OT-protocol depth than OT-first tools |
| **TXOne** | OT-native **endpoint + enforcement** (Edge/Stellar/Element) | Prevention/segmentation focus | 180+ protocols; legacy Windows protection |

**Four patterns define the market:**

1. **Visibility-first, response-second.** Nearly every leader detects well but depends on an external
   SIEM/SOAR to act. Response is the structural gap in the category.
2. **Per-asset appliance economics.** Pricing is per monitored device; Dragos is publicly estimated at
   **$300K–$1.5M/year** for 500–2,000 devices. Collection and the platform are one locked bundle.
3. **Open threat intel, closed feeds.** The depth leaders (Dragos WorldView, Claroty Team82)
   sell their own research. Open **STIX/TAXII/MISP ingestion is rarely a headline capability.**
4. **Consolidation.** Dragos (Accenture), Nozomi (Mitsubishi), and others now sit under larger owners —
   raising buyer questions about independence and roadmap control.

## 2. Where RAT Flea Cortex is now (v1.10.0)

RAT Flea Cortex is a **single software platform** that unifies what the market splits across a sensor
vendor + a SIEM + a SOAR + a threat-intel subscription:

- **Detection + response on one platform** — config-driven engine (8 engines, 261 detections, **812
  protocols recognized / 19 deep-DPI**, full ATT&CK-for-ICS), agentic AI investigation, and **OT-safe
  SOAR with code-enforced safety invariants** (Apache-2.0). Response is native, not bolted on.
- **Two-tier protocol recognition (new in v1.10.0).** 812 recognized — 19 deep-DPI (function-code decode)
  + 326 identified by port/ethertype/signature + 467 device/vendor profiles — counted the way the market's
  "1,000+" numbers are, with the deep-DPI count reported separately and honestly.
- **Own collection — NERVE-PS passive sensor (GA, new in v1.9.0).** Read-only SPAN/TAP + PCAP decode
  through a canonical OT wire decoder; forwards normalized telemetry to the collector. Removes the
  dependence on a third-party sensor to see the plant — while **staying sensor-agnostic** (Nozomi/
  Claroty/Dragos/CEF adapters still ingest).
- **Open threat intel — live STIX 2.x / TAXII 2.1 / MISP loaders (new in v1.9.0).** Push or fetch
  indicators; dedup-merge into runtime matching with actor attribution. No open feed lock-in;
  air-gapped-safe (push a file in).
- **Tiered persistence (new in v1.9.0).** OpenSearch/SQL hot tier + immutable object-store cold tier
  (S3/MinIO or local) with age/size rollover and read-through restore — long-horizon evidence
  retention (NERC CIP / NIS2 / IEC 62443) at object-store cost.
- **Segmentation Assurance** — Intent × Permitted × Observed three-plane reconciliation with 8 firewall
  parsers and rule→file→line path analysis. **Not offered by the visibility-first leaders.**
- **Delivered entirely in the customer's environment**, air-gapped-friendly, transparent (published
  whitepaper, validated against real OT packet captures), config-driven so **buyers can edit detection
  content without code**.

## 3. Honest scorecard

### Where RAT Flea Cortex leads or differentiates
- **Unified detection + safe response + collection + intel in one software** — the market's structural
  gap (response) is RAT Flea Cortex's core. Competitors need an external SIEM/SOAR to act.
- **Open-standard threat intel ingestion** (STIX/TAXII/MISP) vs. mostly closed open feeds.
- **Config-editable detection** — no per-rule code; the engine evaluates declarative `when`/`det`
  content and three stateful engines (windowed, sequence, baseline) generically.
- **Segmentation Assurance** — a differentiator none of the named leaders ship.
- **Air-gapped-first and in-tenant** — nothing leaves the customer environment; feeds and baselines
  work offline.
- **Software economics** — not a per-asset appliance empire; collection is included, not a separate line.

### Where the market still leads RAT Flea Cortex (the honest gaps)
- **Protocol breadth — now largely closed, honestly.** RAT Flea Cortex recognises **812** protocols/variants/device
  profiles via a two-tier catalog (**19 deep-DPI** to the process variable + **326** identified by
  port/ethertype/signature + **467** device/vendor profiles) — counted the way the market's "1,000+"
  figures are (Nozomi explicitly counts "protocols and device profiles together"). The remaining honest
  distinction is **deep-DPI depth**: incumbents decode more protocols all the way down; RAT Flea Cortex's deep tier
  is a curated 19 (expanding). So we no longer trail on *recognition* breadth, only on deep-decode count.
- **Original adversary intelligence.** RAT Flea Cortex **consumes** feeds; it does not yet **produce** tracked-group
  research the way Dragos WorldView / Claroty Team82 do. (On the Next roadmap.)
- **Wireless + endpoint sensing.** No wireless/spectrum monitoring (Nozomi Guardian Air) and no OT
  endpoint agents (Nozomi Arc, TXOne Stellar). RAT Flea Cortex is passive-network-first by design.
- **Install base, validation, and analyst recognition.** The leaders have large deployments, OEM
  partnerships (Rockwell/Schneider), and Gartner/GigaOm placement. RAT Flea Cortex is early and unrecognised.
- **Managed services.** No equivalent to Dragos OT Watch / incident-response retainers.
- **Safe active querying** is not a focus (deliberately passive-first), where Claroty/Tenable offer it.

## 4. Positioning statement

> **RAT Flea Cortex is the OT security platform that closes the loop the market leaves open.** Where
> Nozomi, Claroty, Dragos, and Defender for IoT see the attack and hand it to someone else's SIEM,
> RAT Flea Cortex detects, investigates with agentic AI, and **responds safely on one platform** — with
> its own passive sensor, open STIX/TAXII/MISP intelligence, and long-horizon tiered storage, all
> delivered inside the customer's environment. It is not trying to out-breadth a thousand-protocol
> incumbent; it is trying to be the platform a defender can **act** on.

**Best-fit buyer today:** an operator who wants detection **and** safe response unified, values open
threat-intel standards and in-tenant/air-gapped delivery, and is covered by RAT Flea Cortex's protocol set —
rather than one buying primarily for maximal protocol breadth, wireless sensing, or a managed SOC.

## 5. What this implies for the roadmap

The recent v1.9–1.10 work converts three former "Next" intentions into shipped capabilities. The remaining
honest priorities, in order, narrow the real gaps above:

1. **SSO/OIDC + SCIM + per-tenant RBAC** (enterprise identity — deferred by product owner, next up).
2. **Deep-DPI depth** — grow the 19-protocol function-code decode tier (recognition breadth now at 812).
3. **Original adversary intelligence** to complement consumed feeds.
4. **Sensor fleet management + hardware reference build** for NERVE-PS at scale.

---

### Sources (public, 2026)
- Gartner, *CPS Protection Platforms* reviews & Magic Quadrant — https://www.gartner.com/reviews/market/cps-protection-platforms
- *OT/ICS Security Platform Comparison 2026 — Dragos, Claroty, Nozomi, Defender for IoT* — https://www.decryptiondigest.com/blog/ot-ics-security-platform-comparison-2026-dragos-claroty-nozomi-defender-iot
- *Best Industrial Cybersecurity Platforms (OT/ICS Security) 2026* — https://reliamag.com/topics/guides/best-industrial-cybersecurity-platforms-ot-ics-security-2026
- Nozomi Networks — Threat Intelligence & Arc — https://www.nozominetworks.com/platform/threat-intelligence
- Dragos — Platform & Integrations — https://www.dragos.com/integrations

_Open source · Apache-2.0 · RAT Flea Cortex™ · v1.10.0 · 2026. RAT Flea Cortex™ and RAT Flea Cortex™ are trademarks of
Sudheer Kumar. All other vendor and product names are trademarks of their respective owners, used
nominatively; no affiliation or endorsement is implied._
