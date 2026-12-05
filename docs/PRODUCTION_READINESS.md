<!--
  RAT Flea Cortex — Production readiness notes
  Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).
-->

# Production readiness — what's real, and how it runs

An honest map of what actually works when a customer connects their own telemetry,
after the asset-discovery + live-wiring work.

## The pipeline, end to end (real)

```
your telemetry ──▶ ingest ──▶ detection engine ──▶ alerts / incidents / coverage
                      │                                   │
                      └──▶ asset auto-discovery ──────────┤  (inventory.py)
                                 (hosts, IPs, protocols,   │
                                  Purdue zone from subnets)│
                                                           ▼
                        Early Warning · RBA · attack paths · AI segmentation
                              (all compute on the DISCOVERED assets)
```

- **Detection engine** — parses real telemetry through the config-driven rules and
  produces real alerts, incidents, coverage and segmentation analysis. Working.
- **Asset auto-discovery (`inventory.py`)** — builds the inventory *from the telemetry
  it sees*: hostnames, IPs, the protocols each endpoint speaks, and the Purdue
  zone/level inferred from the configured subnet map. A fresh install starts empty and
  fills in as data flows (verified: 0 assets → ingest → 18 assets in real zones).
- **Enterprise analytics** (Early Warning, RBA, attack paths, AI segmentation) read the
  **live inventory**, so on a real deployment they run on the customer's discovered
  assets, not a demo list. Empty in, empty out — nothing fabricated.
- **Console** — every Enterprise view fetches its **live endpoint** on an Enterprise
  backend (`ENT_LIVE`), and falls back to representative data only when there is no
  backend (standalone / preview / Community teaser).

## Honest status by component

| Component | Status |
|---|---|
| Detection engine (8 engines, 261 detections) | **Production** — runs on real telemetry |
| Asset inventory | **Production** — auto-discovered from telemetry; demo inventory only when seeding |
| Early Warning / RBA / Attack paths / AI segmentation | **Production logic** — compute on discovered assets; console shows live data. Early Warning's exploitation *signals* are still curated (demo-grade) until wired to a live intel feed |
| Copilot personas | **Production** — persona framing live; the copilot's LLM backend is the next real build |
| Compliance & GRC · Multi-site fleet · SIEM/XDR bridge · PRA | **Representative** — console teasers; the deep backends (evidence collection, fleet aggregation, bi-directional connectors, session broker) are the next builds |

## What a customer gets today

A customer who deploys, enables login, points a telemetry source (passive sensor,
syslog, Kafka, or a third-party sensor via the adapters) at it, and runs Enterprise:

- a **real, populated asset inventory** of their environment;
- **real detections, incidents and coverage** from their traffic;
- **Early Warning, risk-based alerting, attack paths and segmentation recommendations**
  computed on their own assets;
- the deep GRC/fleet/SRA modules still showing as representative until built.

Honest bottom line: the **detection-to-response core and the four analytics are real and
usable**; the heavyweight compliance/fleet/remote-access backends are the remaining work.
