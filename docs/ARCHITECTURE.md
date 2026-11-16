# NERVE Cortex — Architecture

> Proprietary. © 2026 Sudheer Kumar. All rights reserved. Patent-pending.

## End-to-end architecture
![NERVE Cortex end-to-end architecture](img/architecture.png)

*Vector source: [`img/architecture.svg`](img/architecture.svg). The seven layers flow top to bottom
(Sources → Collection → Ingestion → NERVE Engine → Agentic AI → OT-safe Response → Experience & API).
Two cross-cutting concerns wrap every layer: the **Proprietary Config** (single source of truth,
schema-validated, LLM-updatable, protected invariants) and **Data Security** (TLS, AES-256, RBAC,
in-tenant AI, residency, audit, retention). Red marks the patent-core inventions: physics-residual
detection driven by an updatable config, and simulate-before-act response with update-proof safety
invariants.*

A layer-by-layer component/function table is in
[`PRODUCT_DOCUMENT.md §3`](PRODUCT_DOCUMENT.md), and the persistence tier in [`STORAGE.md`](STORAGE.md).

## Platform context
NERVE Cortex is one of two products on the NERVE platform:

| Product | Job | Shares |
|---|---|---|
| **NERVE OT-ASM** | Discover assets, internet exposure, KEV CVEs, attack paths | the graph |
| **NERVE Cortex** (this repo) | Detect, investigate and respond to attacks | the graph |

They operate on **one asset & exposure graph**, so every Cortex alert already knows whether its
target is internet-facing, carries a known-exploited vulnerability, or sits on a mapped attack path.

## POC architecture (what this repo builds)
```
                 ┌───────────────────────── backend (FastAPI) ─────────────────────────┐
  sources  logs  │  main.py  ── routes ──┐                                              │
  ───────────────┼──▶ /api/ingest        │   engine.py                                  │
  WIN EDR AUTH   │                        ├─ parse()      line → common schema          │
  FW RA DNS      │                        ├─ detect()     8 engines, 173 rules            │
  ICS HIST WIFI  │                        ├─ correlate()  union-find entity graph        │
  MQTT IOT       │                        ├─ kill_chain() ICS Cyber Kill Chain (2 stage) │
                 │                        └─ attack_path()Purdue-layered movement        │
                 │   data.py   assets · rules · frameworks · sample telemetry            │
                 │   reports.py executive / compliance / incidents  (json·md·csv)        │
                 └──────────────────────────┬───────────────────────────────────────────┘
                                            │ JSON
                     ┌──────────────────────┴───────────────────────┐
                     │ frontend/index.html  full console (static)    │
                     │ frontend/api.html    minimal live-API client  │
                     └───────────────────────────────────────────────┘
```

## Detection pipeline
1. **Parse** — every source line `<ts> <SOURCE> k=v …` is normalised into a common event schema
   (timestamp, source, domain IT/OT, src/dst asset, user, summary). Asset enrichment joins against
   the NERVE graph (Purdue level, criticality, exposure, CVEs).
2. **Detect** — eight engines run over the stream:
   - **Protocol** — who issued which operation to which controller (writes, program downloads,
     mode changes, firmware, restarts, SIS/TriStation, unknown masters).
   - **Physics** — setpoints vs safe envelope, alarm-limit tampering.
   - **Baseline** — bulk reads vs learned baseline, off-window engineering changes, RF de-auth.
   - **Boundary** — Purdue conduit bypass, vendor sessions, internet-exposed HMI logins, ransomware
     precursors, IT brute force / credential dumping.
   - **Sequence** — ordered combinations across engines and with OT-ASM exposure.
   - **IIoT/IoT** — MQTT beaconing to unknown endpoints, exposed devices with default credentials.
   - **Intel** — IoC / signature / known-bad-infrastructure matches from the threat-intel feeds.
   - **Identity** — OT identity & access misuse (service-account interactive logon, dormant-account
     reactivation, MFA bypass, impossible travel, credential reuse across zones).

   The library ships **173 detections with ≥1 rule mapped to every ATT&CK-for-ICS technique**, across
   all major OT protocols (Modbus, DNP3, IEC-104/61850, OPC-UA, CIP, S7, PROFINET, BACnet, …) and
   sectors (power, water, oil & gas, manufacturing, building automation, rail, pharma/chemical,
   maritime). Most are **declarative**: a rule carries a `when:` block the engine evaluates generically,
   so adding a detection is a config change — no code release.
3. **Score** — `severity × asset-criticality + exposure boost (exposed +15, KEV +10)`.
4. **Correlate** — alerts sharing a user/host/controller within 72 h merge into one incident; the
   incident score adds a bonus per ICS tactic advanced and for cross-domain chains.
5. **Explain** — ICS Cyber Kill Chain stage mapping + Purdue attack-path graph per incident.

## Production architecture (beyond the POC)
```
 Collectors (passive DPI @ L1–2, syslog, WEF, remote-access, connectors: Nozomi/Claroty/Dragos/Wazuh)
        │  Kafka / MQTT bus (one-way diode optional for air-gapped sites)
        ▼
 Normalizer  ──▶  Event lake (ClickHouse/OpenSearch, hot/cold tiers, 400-day retention)
        │                     │
        ▼                     ▼
 Detection engines      Entity graph (graph store)  ◀── NERVE OT-ASM exposures
        │                     │
        └────────┬────────────┘
                 ▼
         Incidents + AI agents (triage, investigator, process-engineer, exposure-correlator,
         safety-officer, responder, detection-engineer, compliance) — local model for air-gap
                 ▼
         Reflex SOAR (boundary-only actions, safety tiers 0–3, pre-action simulation)
                 ▼
         Firewalls · EDR · identity · OT remote access · ticketing · reporting
```

Key production properties:
- **No agent on any controller**; passive sensing + safe active queries in the maintenance window.
- **Response only at the boundary** (firewall, remote access, identity); Tier 3 is recommend-only.
- **Air-gap capable**: on-prem core + local model, offline content bundles.
- **Multi-tenant / RBAC** for MSSP delivery.

## Segmentation Assurance plane (v1.3)

Beyond runtime detection, NERVE validates the segmentation design itself by
reconciling three planes — **Intent** (approved conduits), **Permitted** (parsed
device configs), and **Observed** (live traffic). Config parsers cover 8 vendors —
Palo Alto, Cisco ASA/IOS, FortiGate, Juniper SRX, Check Point and Cisco Firepower
(plus generic); findings map to IEC 62443 / NERC CIP-005,
are traced to the rule/file/line, and become OT-safe, tiered remediations at the
IT/OT conduit — never a controller write. A scheduled collector re-assesses and
surfaces drift continuously. See `docs/SEGMENTATION.md`.
