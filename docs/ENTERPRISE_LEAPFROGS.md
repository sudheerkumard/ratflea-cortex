<!--
  RAT Flea Cortex — Enterprise leapfrog features (round 2)
  Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).
-->

# Enterprise leapfrogs — Personas, RBA, Attack Paths, AI Segmentation

Four full-stack Enterprise capabilities built to pull ahead of Nozomi, Claroty, Armis
and Splunk on their own 2026 ground. Each is edition-gated: the **Community** console
shows a locked teaser; the engine ships in the open-core build and goes live on the
**Enterprise** edition (`NERVE_EDITION=Enterprise`). They **interlock** — attack paths
feed the segmentation rules, RBA feeds Early Warning and the copilot.

| Feature | Matches / beats | API | Console |
|---|---|---|---|
| **Copilot personas** | Nozomi **Vantage IQ** personas | `GET /api/copilot/personas` | AI SOC → Private AI copilot |
| **Risk-Based Alerting + dedup** | Splunk **RBA** / Armis **VIPR** | `GET /api/rba` | AI SOC → Risk-based alerting |
| **IT→OT attack paths (live)** | Armis **Attack Pathway Mapping** | `GET /api/attackpaths` | Assets → Exposure & paths |
| **AI segmentation recs** | Cisco/Splunk AI policy recs | `GET /api/segmentation/recommend` | Operate → AI segmentation |

## 1. Copilot personas (`personas.py`)

The same private, tenant-grounded copilot answers in the **voice and priorities of the
role** asking — SOC Analyst, OT Engineer, CISO, Incident Responder, Compliance Officer.
Each persona changes the lens and the starter prompts. Matches Vantage IQ's custom
personas; ours stays air-gapped and per-tenant isolated.

## 2. Risk-Based Alerting + dedup (`rba.py`)

Risk **accumulates per entity** (asset) and surfaces as a **notable** only past a
threshold — asset-criticality-weighted — so the analyst sees a handful of entities
that matter instead of a wall of alerts. On the demo scenario: **95 raw alerts → 8 risk
notables**, PLC-BLR-01 top at risk 2,353 from 30 alerts. Splunk-RBA accumulation +
Armis-VIPR consolidation in one view.

## 3. IT→OT attack paths, live (`attackpaths.py`)

Reachable routes from an internet/IT foothold down the Purdue model to a safety-critical
controller, computed from the **live asset graph** (zones, level, exposure) — not a
static diagram. Ranks paths by business risk, finds **choke points** (fix one, cut every
path through it). Pairs with Early Warning: *what* they target → *how they get there*.
On the demo: 7 paths, HMI-01 cuts 4, IIOT-GW-04 cuts 2.

## 4. AI segmentation recommendations (`segrec.py`)

Turns Segmentation Assurance **gaps** into the **fix**: concrete least-privilege conduit
rules, each ranked by **how many attack paths it cuts**, with an IEC 62443 conduit
mapping, a risk-reduction estimate, a priority, and a ready-to-review rule line. Grounded
in the live attack-path graph, so the top recommendation (a conduit at HMI-01, −57% of
paths) is the one that matters most. Simulate-first, then push — never a blind change.

## Edition & gating

```
GET /api/rba   (and the others)
  Community   → { "edition_locked": true, "feature": "rba", "value": [ … ] }
  Enterprise  → { "generated": true, … }
```

Catalog: `rba` and `seg_ai` are new P1 Enterprise features in `editions.py`; personas
reuse the `copilot` entitlement and attack paths reuse `exposure`. Curated demo data in
the open-core build is illustrative; Enterprise drives the engines from live telemetry,
curated open-source intel (CISA KEV, MITRE ATT&CK-ICS, vendor advisories) and your
STIX/TAXII/MISP ingest. No engine makes network calls.

## Files

- Backend: `backend/app/{personas,rba,attackpaths,segrec}.py`, routes in `main.py`,
  catalog in `editions.py`, tests in `backend/tests/test_leapfrog.py`.
- Frontend: `frontend/index.html` — nav tabs, teasers, and the views
  `vRba` / `vSegAi`, persona selector in `vCopilot`, live paths in `vExposure`.
