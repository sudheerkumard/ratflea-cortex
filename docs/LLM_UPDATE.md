# Updating the RAT Flea Cortex engine (people, `nervectl`, or an LLM)

> RAT Flea Cortex™ — Community Edition · © 2026 Sudheer Kumar · Apache-2.0

The RAT Flea Cortex engine has **no hard-coded rules, playbooks, connectors or scenarios**.
Everything it runs comes from the unified config tree under [`/config`](../config).
That is deliberate: it means a future LLM (or any automation) can extend the
platform by changing **config**, and the change flows straight into the engine —
detection, response, the plugin marketplace and the console — with no code edit
and no redeploy.

```
          ┌─────────────────────────────────────────────┐
  person  │                                             │
 nervectl ├──►  validate (schema.py)  ──►  write /config │
   LLM ───┤            │ reject if bad / unsafe          │
          │            ▼                                 │
          │     nerve_config.load()  ──►  data.apply_config()
          │            │                                 │
          │            ▼                                 │
          │     engine re-runs  ──►  /api/config  ──► console
          └─────────────────────────────────────────────┘
```

## The three ways in — all the same validated path

### 1. HTTP (what an LLM/agent uses)
```bash
curl -X POST localhost:8000/api/engine/update -H 'Content-Type: application/json' -d '{
  "target": "rules",
  "item": {"id":"CTX-AI-021","eng":"Sequence","dom":"ot","sev":"High",
           "name":"Anomalous engineering sequence after-hours",
           "tech":["T0843"],"sr":["SR 3.4"],"pb":"RX-G1","kc":"modify"}
}'
# -> {"target":"rules","id":"CTX-AI-021","applied":true,"rules":63, ...}
```
Targets: `rules`, `playbooks`, `connectors`, `scenarios`. Reload is automatic.

### 2. CLI
```bash
cd backend
./nervectl status                 # product, counts, feature flags, safety
./nervectl add-rule new_rule.json # validated, persisted, hot-loaded
./nervectl validate               # check the whole config against the schema
./nervectl reload
```

### 3. Edit the YAML directly
Edit the file under `/config`, then `POST /api/engine/reload` (or `nervectl reload`).

## Guardrails (why this is safe to let an LLM drive)
- **Schema validation** — every change is checked by `app/schema.py` (pydantic).
  A malformed rule, an unknown engine, or a bad tier is rejected before it loads.
- **Allowed targets** — only `rules`, `playbooks`, `connectors`, `scenarios`
  (set in `nerve.config.yaml → llm_update.allowed_targets`).
- **Protected safety fields** — `safety.controller_write` is `forbidden` and
  `safety.max_autonomous_tier` is capped. These are listed under
  `llm_update.protected` and are never weakened by an update. The engine will not
  autonomously write to a Level 0–1 controller, whatever a playbook says.
- **Audit** — every applied change is recorded (`llm_update.audit: true`).

## What lives in config
| File | Drives |
|---|---|
| `nerve.config.yaml` | product/branding, engine settings, safety, feature flags, update policy |
| `engine/rules.yaml` | the detection rule set (all engines) |
| `engine/playbooks.yaml` | Reflex response playbooks + safety tiers |
| `connectors/plugins.yaml` | the plugin marketplace catalog |
| `scenarios/scenarios.yaml` | demo / replay scenarios |
| `compliance/frameworks.yaml` | framework posture + control register |
