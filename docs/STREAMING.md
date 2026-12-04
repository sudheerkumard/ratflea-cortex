# RAT Flea Cortex™ — Streaming ingestion (live feeds)

> Community Edition · © 2026 Sudheer Kumar · Apache-2.0

RAT Flea Cortex runs on **live feeds**, not just scenario replays. A pluggable ingestion layer
(`backend/app/ingest.py`) delivers raw log lines to the real detection engine; results persist to the
storage tier and stream to the console over Server-Sent Events.

## Sources
| Source | Config `ingestion.source` | Needs | Notes |
|---|---|---|---|
| Off (scenarios) | `off` (default) | — | deterministic demo/PoC |
| Synthetic generator | `synthetic` | — | re-timestamps scenario telemetry as "now" — a live demo with no broker |
| **Syslog (UDP)** | `syslog` | — (stdlib) | listens on `ingestion.port` (default 5514) |
| **MQTT** | `mqtt` | `paho-mqtt` | subscribes `ingestion.topic` on `MQTT_URL` |
| **Kafka** | `kafka` | `kafka-python` | consumes `ingestion.topic` from `KAFKA_BROKERS` |
| **HTTP push** | any | — | `POST /api/stream/push` always available (HEC-style) |

Select via `config/nerve.config.yaml` → `ingestion.source`, or env `NERVE_INGEST` (env wins).

```bash
# live demo (no broker needed)
NERVE_INGEST=synthetic NERVE_INGEST_INTERVAL=2 uvicorn app.main:app
# real syslog on UDP/5514
NERVE_INGEST=syslog NERVE_SYSLOG_PORT=5514 uvicorn app.main:app
# push lines from anything
curl -X POST localhost:8000/api/stream/push -H 'content-type: application/json' \
     -d '{"lines":"2026-11-13T14:00:00Z ICS proto=modbus func=write ..."}'
```

## How it works
Each received line is parsed and normalized, run through the six-engine detector over a rolling window,
correlated, **persisted** to the storage tier, and any new event/alert is **published** to subscribers.
The same engine and safety logic apply — streaming changes the *source*, not the analysis.

## Live API
| Endpoint | Purpose |
|---|---|
| `GET /api/stream` | Server-Sent Events: `{type:"event"|"alert", …}` as they occur |
| `POST /api/stream/push` | HTTP push ingestion (role: responder) |
| `GET /api/stream/status` | source, counters, window size, live flag |

## Console
When the console is served by the backend with a live source on, it subscribes to `/api/stream` and shows
a floating **LIVE** pulse (events/alerts streamed) with per-alert toasts. As a standalone static artifact
(no backend) it simply shows the demo data — the subscription no-ops.

## Production notes
- Front syslog/MQTT/Kafka inputs on the OT-DMZ collector; keep OT collection passive.
- Scale by running multiple API replicas behind the load balancer (SSE is per-connection); use the SQL/
  OpenSearch store so all replicas share persisted state.
- `paho-mqtt` / `kafka-python` are optional extras — enable in `requirements.txt` when those sources are used.
