# RAT Flea Cortex™ — Segmentation Assurance

> Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).

Segmentation Assurance is RAT Flea Cortex's own approach to validating OT network
segmentation. A configuration-only validator answers **one** question — *what do
my firewall rules permit?* RAT Flea Cortex triangulates **three planes of truth** and
reconciles them:

| Plane | Source | Answers |
|---|---|---|
| **Intent** | the segmentation design — approved conduits (`config/segmentation/policy.yaml`) | what *should* be allowed |
| **Permitted** | parsed firewall/router/switch configs | what the rules *actually* allow |
| **Observed** | the live RAT Flea Cortex engine (analyzed traffic) | what *has really crossed* |

Every gap between two planes is a specific, severity-ranked finding mapped to
IEC 62443 and NERC CIP-005 and traced to the responsible rule, file and line.

## Finding categories

| Category | Meaning | Severity |
|---|---|---|
| `observed_not_intended` | traffic crossed a line the design forbids (active breach) | Critical |
| `inbound_to_isolated` | a config permits inbound to a safety/isolated zone | Critical |
| `observed_not_permitted` | traffic with no rule that allows it (drift / shadow path) | High |
| `permitted_not_intended` | config allows a path the design never approved (latent exposure) | High / Medium |
| `broad_rule` | overly broad `any/any` or any-service allow | High / Medium |
| `intended_not_permitted` | design approves a conduit no rule implements (operational gap) | Medium |
| `permitted_unused` | permitted + approved but never observed (dead rule / surface) | Low |
| `shadowed_rule` | a rule fully covered by an earlier broader allow (redundant) | Low |

The signature output a config-only tool cannot produce: *the firewall permitted
the exact `Enterprise → Process` path the attacker observably used, and it was
never in the design.*

## Supported inputs (Phase 1–4)

- **Parsers (8 vendors):** Palo Alto (PAN-OS `set`), Cisco ASA (`access-list`),
  Cisco IOS (`ip access-list` with wildcard masks), FortiGate
  (`config firewall policy`), Juniper SRX (`set security policies`),
  **Check Point** (R80+ Management-API JSON export — address objects + rulebase),
  **Cisco Firepower / FTD** (`show access-control-config`), and a generic JSON
  ruleset. Each parsed rule carries `file` + `line` for traceability.
- **Path analysis:** for any `src → dst` (IP, asset or zone), trace the permitted
  path back to the exact rule(s), file and line — inside the three-plane model,
  so the result also states whether the path is *approved* and *in use*.
- **Scheduled collection:** configs are collected on a schedule. Air-gapped-safe
  by default (stage files into a drop directory, or plug a per-device SSH/API
  fetcher). Collection re-assesses automatically.
- **Rule hygiene:** shadowed / redundant rules (fully covered by an earlier
  broader allow **on the same device**) are flagged.

## Phase 3 — active and continuous (RAT Flea Cortex's edge)

A config-only validator produces a report. RAT Flea Cortex closes the loop:

- **OT-safe remediation.** Every finding becomes a tiered, approval-gated action
  at the IT/OT conduit — *block this path, scope this rule, remove this dead rule*
  — and **never a controller write**. Remediations carry `touches_process: false`
  and honour the same safety invariants as every RAT Flea Cortex response, so they can drop
  straight into the SOAR queue without risking the plant.
- **Segmentation drift.** Posture is compared against a baseline on every
  collection/assessment: a *new permitted path*, a *new violation*, or a
  *resolved* one is surfaced continuously — not once a year in an audit.

## Phase 4 — hygiene & the live SOC (completes the epic)

- **Shadowed-rule auto-cleanup.** Rule-hygiene findings become safe, tier-0
  removal suggestions. A shadow suggestion **names the exact covering rule**
  (file:line) so a network owner can see *why* the rule is redundant and retire
  it in one change. These are the only fixes RAT Flea Cortex marks fully autonomous —
  anything that could affect a live path stays human-gated. `GET .../cleanup`.
- **Live incident timeline.** Active violations (observed-not-intended, drift,
  isolated-zone exposure) are emitted as ATT&CK-for-ICS events (`T0886`,
  Lateral Movement) and **published onto the same live event stream** as every
  other RAT Flea Cortex detection — carrying their evidence and permitting rule with them,
  so an analyst opens one and sees the full three-plane context in the incident
  flow, not a separate report. `GET .../timeline`; published at startup and on
  each collection.

## Interfaces

- `GET  /api/segmentation/policy` — zones, intended conduits, isolated zones, vendors
- `GET  /api/segmentation/report` — full three-plane reconciliation + score
- `GET  /api/segmentation/path?src=&dst=` — rule→file→line path analysis
- `GET  /api/segmentation/collector` — scheduled-collection status
- `GET  /api/segmentation/remediations` — OT-safe tiered fixes for current findings
- `GET  /api/segmentation/cleanup` — safe tier-0 rule-hygiene removals (shadowed/dead)
- `GET  /api/segmentation/timeline` — active violations as incident-timeline events
- `GET  /api/segmentation/drift` — posture drift since baseline
- `POST /api/segmentation/assess` — assess uploaded configs (analyst)
- `POST /api/segmentation/collect` — force a collection cycle + refresh timeline (admin)
- `POST /api/segmentation/baseline` — set the drift baseline (analyst)
- CLI: `nervectl segmentation`
- Console: **Segmentation assurance** view (findings, reconciliation matrix,
  recommended fixes, safe auto-cleanup, live incident timeline, path trace)

## Configuration

`config/segmentation/policy.yaml` holds the design: Purdue levels, subnet→zone
map, `intended_conduits`, `isolated_zones`, `collection.sources`, and scoring
weights. It loads like any other RAT Flea Cortex config (schema-validated, hot-reloaded).

## Honest limitations

- Eight vendor parsers ship (Palo Alto, Cisco ASA, Cisco IOS, FortiGate,
  Juniper SRX, Check Point, Cisco Firepower, generic); further vendors are
  additive. Check Point is parsed from its Management-API JSON export (the
  realistic integration path), not CLI text.
- The **Observed** plane depends on sensor/traffic coverage; an un-sensored
  segment degrades to a two-plane assessment (still richer than config-only).
- Output is **evidence**, not a certified attestation.
