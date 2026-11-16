# NERVE Cortex™ — Proprietary Configuration

> Proprietary and unpublished work of Sudheer Kumar; patent application in preparation. CONFIDENTIAL.

This directory is the **single source of truth** for the NERVE engine. The backend
loads it at startup; the console renders branding, feature flags and the plugin
marketplace from it via `GET /api/config`. Change config here and the whole
platform changes — no code edit.

```
config/
├── nerve.config.yaml          # root: product, branding, engine, safety, flags, update policy
├── engine/
│   ├── rules.yaml             # detection rules (62) across the 6 engines
│   └── playbooks.yaml         # Reflex playbooks + OT safety tiers
├── connectors/
│   └── plugins.yaml           # plugin marketplace catalog (30+ connectors)
├── scenarios/
│   └── scenarios.yaml         # demo / replay scenarios (incl. Rail IEC-104)
└── compliance/
    └── frameworks.yaml        # framework posture + control register
```

## Editing
- Validate after any hand edit: `cd backend && ./nervectl validate`
- Apply without restart: `POST /api/engine/reload` (or `nervectl reload`)
- Programmatic/LLM changes: `POST /api/engine/update` — see [`../docs/LLM_UPDATE.md`](../docs/LLM_UPDATE.md)

## Safety is not configurable away
`nerve.config.yaml → safety.controller_write: forbidden` and `max_autonomous_tier`
are **protected**. The engine never writes to a Level 0–1 controller on its own,
and no config update (including an LLM's) can change that.

## Per-customer deployment
Override the config location with the `NERVE_CONFIG_DIR` environment variable to
point the engine at a customer-specific config tree, keeping this one as the
reference baseline.
