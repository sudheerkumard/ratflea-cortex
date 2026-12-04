# RAT Flea Cortex — Architecture

> Community Edition · © 2026 Sudheer Kumar · Apache-2.0

## End-to-end architecture
![RAT Flea Cortex end-to-end architecture](img/architecture.png)

*Vector source: [`img/architecture.svg`](img/architecture.svg). The seven stages flow left to right
(Sources → Collection → Ingestion → RAT Flea Cortex Engine → Agentic AI → OT-safe Response → Experience & API),
grouped into three phases (Ingest & Normalize · Detect & Decide · Respond & Operate).
Two cross-cutting planes wrap every stage: the **Open Configuration plane** (single source of truth,
schema-validated, LLM-updatable, protected invariants) and the **Security & Data plane** (TLS, AES-256, RBAC + OIDC SSO,
in-tenant AI, residency, audit, retention). Red marks the patent-core inventions: physics-residual
detection driven by an updatable config, and simulate-before-act response with update-proof safety
invariants.*

A layer-by-layer component/function table is in
[`PRODUCT_DOCUMENT.md §3`](PRODUCT_DOCUMENT.md), and the persistence tier in [`STORAGE.md`](STORAGE.md).

## Platform context
RAT Flea Cortex is one of two products on the RAT Flea platform:

| Product | Job | Shares |
|---|---|---|
| **RAT Flea OT-ASM** | Discover assets, internet exposure, KEV CVEs, attack paths | the graph |
| **RAT Flea Cortex** (this repo) | Detect, investigate and respond to attacks | the graph |

They operate on **one asset & exposure graph**, so every Cortex alert already knows whether its
target is internet-facing, carries a known-exploited vulnerability, or sits on a mapped attack path.

## POC architecture (what this repo builds)
```
                 ┌───────────────────────── backend (FastAPI) ─────────────────────────┐
  sources  logs  │  main.py  ── routes ──┐                                              │
  ───────────────┼──▶ /api/ingest        │   engine.py                                  │
  WIN EDR AUTH   │                        ├─ parse()      line → common schema          │
  FW RA DNS      │                        ├─ detect()     8 engines, 261 rules            │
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
   the RAT Flea Cortex graph (Purdue level, criticality, exposure, CVEs).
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

   The library ships **261 detections with ≥1 rule mapped to every ATT&CK-for-ICS technique**, across
   all major OT protocols (Modbus, DNP3, IEC-104/61850, OPC-UA, CIP, S7, PROFINET, BACnet, …) and
   sectors (power, water, oil & gas, manufacturing, building automation, rail, pharma/chemical,
   maritime). Most are **declarative** — a rule carries a `when:` block the engine evaluates generically,
   so adding a detection is a config change, no code release.

   Robustness comes from three things beyond single-event matching:
   - **Function-code registry** (`config/engine/protocols.yaml`) — every ICS event is enriched with
     `fcode` and a risk `fclass` (read / write / program / admin / safety / config / recon / diagnostic).
     A detection can match a **class** of operations (any write to a controller) and still name the exact
     code (Modbus FC-6, DNP3 Direct Operate, CIP Set-Attribute, IEC-104 C_SC …).
   - **Vendor packs** — rules keyed to the equipment's vendor (Siemens, Rockwell/Allen-Bradley,
     Schneider/Modicon, GE, Emerson, Honeywell, Yokogawa, ABB, Omron, Mitsubishi), so a detection fires
     for the right controller with the right semantics.
   - **Stateful engines, all config-driven:** a **windowed-threshold** engine (`win:` — scans, floods,
     brute force, enumeration), a **declarative sequence** engine (`seq:` — ordered multi-stage chains
     sharing an entity, within a window), and a **first-seen baseline** engine (`baseline:` — a flow or
     protocol absent from the learned-good baseline).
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
 Detection engines      Entity graph (graph store)  ◀── RAT Flea OT-ASM exposures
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

Beyond runtime detection, RAT Flea Cortex validates the segmentation design itself by
reconciling three planes — **Intent** (approved conduits), **Permitted** (parsed
device configs), and **Observed** (live traffic). Config parsers cover 8 vendors —
Palo Alto, Cisco ASA/IOS, FortiGate, Juniper SRX, Check Point and Cisco Firepower
(plus generic); findings map to IEC 62443 / NERC CIP-005,
are traced to the rule/file/line, and become OT-safe, tiered remediations at the
IT/OT conduit — never a controller write. A scheduled collector re-assesses and
surfaces drift continuously. See `docs/SEGMENTATION.md`.
