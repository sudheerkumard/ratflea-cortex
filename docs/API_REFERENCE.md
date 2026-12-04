# RAT Flea Cortex — API Reference (POC)

Base URL: `http://localhost:8000`  ·  Interactive docs: `/api/docs`  ·  OpenAPI: `/api/openapi.json`

All responses are JSON unless noted. No auth in the POC (add OAuth2/OIDC + RBAC for production).

## Meta
| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | Liveness + event/alert/incident counts |
| GET | `/api/overview` | KPIs: counts, exposure, detections-by-engine, compliance % |

## Detections & incidents
| Method | Path | Description |
|---|---|---|
| GET | `/api/incidents` | All correlated incidents (score, severity, kill chain, attack path) |
| GET | `/api/incidents/{id}` | One incident in full |
| GET | `/api/alerts` | All rule detections (flat) |
| GET | `/api/events?limit=200` | Normalised event stream |

## Assets & hunt
| Method | Path | Description |
|---|---|---|
| GET | `/api/assets` | Asset inventory (Purdue level, criticality, exposure, CVE/KEV) |
| GET | `/api/assets/{name}` | Asset record + related incidents + detections |
| GET | `/api/rules` | Detection rule library (ATT&CK + IEC 62443 mapped) |
| GET | `/api/sectors` | Per-sector content packs |
| GET | `/api/search?q=...` | Search events/alerts/assets. Supports `key=value` (proto, host, func, severity, zone) and free text |

## Hyperautomation (Reflex)
| Method | Path | Description |
|---|---|---|
| GET | `/api/automation/workflows` | Automation workflows (trigger, steps, safety tier, runs) |
| GET | `/api/automation/triggers` | Event-driven triggers |
| GET | `/api/automation/integrations` | Integration catalog (40+ connectors by category) |

## Platform config & engine control (config-driven)
The unified config under `/config` is the single source of truth. These endpoints
expose it and let a person, `nervectl`, or an LLM update the engine. See `docs/LLM_UPDATE.md`.
| Method | Path | Body | Description |
|---|---|---|---|
| GET | `/api/config` | — | Public platform config: product, branding, feature flags, counts, connectors, scenarios (what the console renders from) |
| GET | `/api/connectors` | — | Plugin marketplace catalog |
| GET | `/api/engine/rules` | — | The live detection-rule set the engine is running |
| POST | `/api/engine/update` | `{"target":"rules\|playbooks\|connectors\|scenarios","item":{…}}` | Validate + persist + hot-load a change into the engine (the LLM/automation hook). Rejects malformed or unsafe input |
| POST | `/api/engine/reload` | — | Reload the whole config from disk and re-run analysis |

```bash
# the LLM/automation hook — add a detection rule; engine runs it immediately
curl -s -X POST localhost:8000/api/engine/update -H 'Content-Type: application/json' -d '{
  "target":"rules",
  "item":{"id":"CTX-AI-021","eng":"Sequence","dom":"ot","sev":"High",
          "name":"Anomalous engineering sequence after-hours",
          "tech":["T0843"],"sr":["SR 3.4"],"pb":"RX-G1","kc":"modify"}}'
```

## Cortex Copilot (Q&A)
| Method | Path | Body | Description |
|---|---|---|---|
| POST | `/api/ask` | `{"question":"..."}` | Natural-language Q&A grounded in the current analysis. Returns `{question, answer, intent, refs}`. Intents: asset, exposed, critical, killchain, alerts, threats, automation, compliance, recommend, incident, help. Deterministic and grounded — the same code powers the console chat box and runs offline in the POC. Each incident also carries `recommendation` and `suggested_actions` (tiered, with approval + auto flags) for proactive "next action" prompts. |

## Compliance & reports
| Method | Path | Description |
|---|---|---|
| GET | `/api/compliance` | Framework posture + control register + open gaps |
| GET | `/api/reports/{type}?period=Weekly&fmt=json` | `type` ∈ executive·compliance·incidents; `period` ∈ Weekly·Monthly·Yearly; `fmt` ∈ json·markdown·csv |

## Scenarios
| Method | Path | Description |
|---|---|---|
| GET | `/api/scenarios` | List the 6 demo scenarios (water intrusion, energy IEC-104 breaker, oil & gas SIS, manufacturing ransomware, water dosing, IIoT botnet) |
| POST | `/api/scenario/{key}` | Load a scenario and re-run analysis |

## Ingest (re-run analysis)
| Method | Path | Body | Description |
|---|---|---|---|
| POST | `/api/ingest` | `{"logs":"<lines>","replace":true}` | Analyse new telemetry |
| POST | `/api/reset` | — | Reset to the built-in demo scenario |

## Examples
```bash
# health
curl -s localhost:8000/api/health

# top incident with kill chain + attack path
curl -s localhost:8000/api/incidents | jq '.[0] | {id,sev,score,assets}'

# asset record
curl -s localhost:8000/api/assets/HMI-01 | jq '{incidents,detections:(.detections|length)}'

# monthly executive report as Markdown
curl -s "localhost:8000/api/reports/executive?period=Monthly&fmt=markdown"

# ingest customer logs
curl -s -X POST localhost:8000/api/ingest -H 'Content-Type: application/json' \
  -d '{"logs":"2026-10-25T02:31:09Z ICS proto=modbus src=10.20.4.31 dst=10.50.1.10 func=write register=40012","replace":true}'

# ask the Copilot (same engine as the console chat box)
curl -s -X POST localhost:8000/api/ask -H 'Content-Type: application/json' \
  -d '{"question":"what should we do?"}' | jq '{intent, answer}'
```

## Event line format
```
<ISO8601Z> <SOURCE> key=value key="quoted value" ...
```
`SOURCE` is one of: `WIN SYSMON EDR DNS FW RA AUTH ICS HIST WIFI MQTT IOT`.
Common keys: `src dst src_ip host user proto func register count tag old new unit action target vendor broker topic`.

## Segmentation Assurance (v1.3)

Intent × Permitted × Observed reconciliation. Parses firewall/router/switch configs
from 8 vendors (Palo Alto, Cisco ASA, Cisco IOS, FortiGate, Juniper SRX,
Check Point, Cisco Firepower, generic) and reconciles against the approved design
and live traffic.

| Method | Path | Purpose |
|---|---|---|
| GET  | `/api/segmentation/policy` | zones, intended conduits, isolated zones, supported vendors |
| GET  | `/api/segmentation/report` | full three-plane reconciliation + score + findings + remediations + cleanup + timeline |
| GET  | `/api/segmentation/path?src=&dst=` | trace a src→dst permitted path to the exact rule, file and line |
| GET  | `/api/segmentation/remediations` | OT-safe tiered fixes (boundary only; never a controller write) |
| GET  | `/api/segmentation/cleanup` | safe tier-0 rule-hygiene removals (shadowed names its covering rule; dead rules) |
| GET  | `/api/segmentation/timeline` | active violations as ATT&CK-for-ICS incident-timeline events (T0886) |
| GET  | `/api/segmentation/drift` | posture drift since the baseline |
| GET  | `/api/segmentation/collector` | scheduled-collection status |
| POST | `/api/segmentation/assess` | assess uploaded configs (analyst) |
| POST | `/api/segmentation/collect` | force a collection cycle + refresh live timeline (admin) |
| POST | `/api/segmentation/baseline` | set the drift baseline (analyst) |

Active segmentation violations are also **published onto the live SSE event
stream** (`/api/stream`, `type:"segmentation"`) at startup and on each collection,
so they appear on the incident timeline alongside engine detections.

See `docs/SEGMENTATION.md` for the concept and finding categories.

## Protocol recognition catalog (v1.10)
Two-tier model — **deep DPI** (full function-code decode) + **identification** (recognised by
port/ethertype/signature) + **device/vendor profiles**. Counted the way CPS vendors count "1,000+"
(protocols + variants + device profiles); the deep-DPI count is reported separately.

| Method | Path | Description |
|---|---|---|
| GET | `/api/protocols` | Catalog list; filters `tier` ∈ deep·identify, `domain`, `q` (search), `limit` |
| GET | `/api/protocols/summary` | Headline counts: deep-DPI vs recognized, by-domain, vendor count |

`/api/version` also returns the tiered counts under `protocols`. Current catalog: **812 recognized**
— 19 deep-DPI + 326 identified + 467 device profiles, across 221 vendors. Defined in
`config/engine/protocol_catalog.yaml`.

## Threat-intel feeds (v1.9)
Live STIX 2.x / TAXII 2.1 / MISP loaders into the intel scheduler. Air-gapped-safe (push content in);
indicators dedup-merge into runtime IoC matching with actor attribution.

| Method | Path | Description |
|---|---|---|
| GET | `/api/intel` | Indicators, actors, coverage, scheduler stats |
| GET | `/api/intel/feeds` | Configured feeds + per-feed load status |
| POST | `/api/intel/feeds/load` | `{"type":"stix\|taxii\|misp","name":"…","content":"…"}` — load a pushed export (admin) |

## Sensor telemetry — NERVE-PS collector (v1.9)
Endpoint the native passive sensor (`sensor/nerve-ps`) forwards decoded OT telemetry to; each line
streams through the engine onto the live console.

| Method | Path | Description |
|---|---|---|
| POST | `/api/ingest/telemetry` | `{"lines":"<newline-separated RAT Flea Cortex telemetry>","sensor":"nerve-ps"}` (responder) |

## Tiered storage archive (v1.9)
Hot search tier + immutable object-store cold tier (`storage.backend: tiered`). Runs age out of the
hot tier by count/age; the cold tier retains them for the full horizon and restores on demand.

| Method | Path | Description |
|---|---|---|
| GET | `/api/store/archive` | Cold-tier manifest (runs retained beyond the hot window) |
| POST | `/api/store/archive/restore` | `{"run_id":"…"}` — restore an archived run into the hot tier (admin) |

See `docs/STORAGE.md` for backends and tiering, `docs/NERVE_PASSIVE_SENSOR_SPEC.md` for the sensor.
