<!--
  RAT Flea Cortex — Connecting Your Telemetry
  Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).
-->

# Connecting Your Telemetry

This guide takes a customer from the **demo console** to a **fresh, empty console** fed by **their own
OT/IT telemetry**, which RAT Flea Cortex then analyzes against its built-in detection rules.

---

## Is it agent-based or agentless?

**Agentless.** RAT Flea Cortex never installs software on your PLCs, HMIs, RTUs, or servers — that would be
unsafe on OT. It gets its data two ways, and you can use either or both:

1. **Passive network sensing (recommended for OT).** The native **RAT Flea Cortex Passive Sensor (NERVE-PS)**
   sits on a **SPAN/mirror port or a network TAP** and *reads* traffic. It is **read-only and cannot
   transmit** on a monitored OT segment — it is invisible on the wire. It decodes OT protocols (Modbus,
   DNP3, IEC-104, IEC-61850, OPC-UA, EtherNet/IP, S7, PROFINET, BACnet, …) into normalized telemetry and
   forwards it to Cortex. See **[NERVE_PASSIVE_SENSOR_SPEC.md](NERVE_PASSIVE_SENSOR_SPEC.md)**.

2. **Forwarding from systems you already have.** Point your existing **syslog, SIEM, firewalls, OT sensors
   (Nozomi/Claroty/Dragos), EDR, identity, and threat-intel feeds** at Cortex. It is **sensor-agnostic** —
   it normalizes all of them into one format and runs the same detections.

```
   PLCs / HMIs / RTUs ─┐
   Switches (SPAN/TAP)─┼──► NERVE-PS (passive, read-only) ─┐
                       │                                    │
   Firewalls / NDR ────┤                                    ├──►  RAT Flea Cortex engine
   Existing OT sensors ┤──► adapters / syslog / Kafka / API ┤      (detection rules, physics,
   SIEM / EDR / IdP ───┘                                    │       baseline, correlation)
                                                            └──►  Alerts · Incidents · Console
```

Nothing you send ever leaves your environment — collection, analysis, and storage all stay inside your
boundary (see [DATA_SECURITY.md](DATA_SECURITY.md)).

---

## Step 1 — Start with a fresh (empty) console

Out of the box, the console shows a **built-in demo** (the "Riverside Water & Power" scenario) so you can
explore the features. For a real deployment you want it **empty**, then filled by your own data.

Turn demo seeding **off** — add this to your `.env` (next to `docker-compose.yml`):

```ini
NERVE_SEED_DEMO=false
```
…then recreate the stack:
```bash
docker compose down
docker compose up -d
```

Open **http://localhost:8000** — the Command center now shows **0 assets · 0 detections · 0 incidents**.
It stays empty until **you** send telemetry (Step 2). The detection rules, compliance frameworks, and
connector catalog are still there — only the sample *data* is gone.

> Prefer config over env? Set `ingestion.seed_demo: false` in `config/nerve.config.yaml` instead.

---

## Step 2 — Send your telemetry

Pick the method that matches your environment. You can combine several.

| Method | Best for | How to turn it on |
|---|---|---|
| **A. RAT Flea Cortex Passive Sensor** | OT networks (SPAN/TAP) | Deploy NERVE-PS; it POSTs to `/api/ingest/telemetry` |
| **B. Syslog** | Firewalls, switches, servers, most SIEMs | `ingestion.source: syslog` (UDP :5514) |
| **C. Kafka / MQTT** | Streaming pipelines, IIoT brokers | `ingestion.source: kafka` or `mqtt` |
| **D. Third-party OT sensors** | You already run Nozomi / Claroty / Dragos | POST their alerts to `/api/ingest/adapter` |
| **E. Direct API push** | Scripts, custom collectors, one-off imports | POST to `/api/ingest/telemetry` |

### A. Passive sensor (agentless, OT)
Deploy NERVE-PS on a host with a mirror of your OT traffic. It decodes and forwards automatically.
Full build and placement guide: **[NERVE_PASSIVE_SENSOR_SPEC.md](NERVE_PASSIVE_SENSOR_SPEC.md)**.

### B. Syslog (point your existing devices at Cortex)
In `config/nerve.config.yaml`:
```yaml
ingestion:
  seed_demo: false
  source: syslog          # was: off
  bind: "0.0.0.0"
  port: 5514              # UDP; override with NERVE_SYSLOG_PORT
```
Expose the port (add `"5514:5514/udp"` under the `cortex` service `ports:` in `docker-compose.yml`),
recreate, then point your firewalls/switches/SIEM at `udp://<cortex-host>:5514`. Events stream in live.

### C. Kafka / MQTT
```yaml
ingestion:
  seed_demo: false
  source: kafka           # or: mqtt
  brokers: "broker1:9092" # kafka   (env KAFKA_BROKERS)
  url: "localhost:1883"   # mqtt    (env MQTT_URL)
  topic: "nerve-logs"     # kafka topic / mqtt topic (e.g. nerve/#)
```

### D. Third-party OT sensors (Nozomi / Claroty / Dragos / CEF)
Forward each sensor alert as-is; Cortex normalizes it. Supported vendors: `nozomi`, `claroty`, `dragos`,
`cef`, `generic`.
```bash
curl -s -X POST http://localhost:8000/api/ingest/adapter \
  -H "Authorization: Bearer <your-session-or-api-token>" \
  -H "Content-Type: application/json" \
  -d '{"vendor":"nozomi","payload":{ ...one alert or a list... }}'
```

### E. Direct API push (normalized lines)
Send one or more [normalized telemetry lines](TELEMETRY_SCHEMA.md) straight to the collector:
```bash
curl -s -X POST http://localhost:8000/api/ingest/telemetry \
  -H "Authorization: Bearer <your-session-or-api-token>" \
  -H "Content-Type: application/json" \
  -d '{"sensor":"nerve-ps","lines":"2026-12-05T10:00:00Z ICS proto=modbus func=write_single_register src=10.0.0.9 dst=10.20.0.5 ..."}'
```
Every line is analyzed the instant it arrives.

> **Getting a token:** with login on, sign in, then `POST /api/auth/login` returns a bearer token (see
> [AUTHENTICATION.md](AUTHENTICATION.md) §6). Service accounts (sensors, scripts) use scoped **API keys**.

---

## Step 3 — What Cortex does with it

Every event you send — whatever the source — is normalized to one line format and run through the same
engine, which applies the **built-in detection rules** (protocol misuse, physics/safety limits, baseline
deviation, Purdue boundary crossings, IIoT/IoT, and multi-step sequences, all mapped to MITRE ATT&CK for
ICS and IEC 62443). Matches become **alerts**; correlated alerts become **incidents**. Everything appears
live on the console within seconds.

You don't write rules to get started — the product ships with the detection content. To tune or add rules
later, see `nervectl rules` / `nervectl add-rule` and **[BASELINING.md](BASELINING.md)** (learn your site's
normal traffic so baseline detections fit your environment).

**Asset inventory:** on a fresh install the asset list starts empty and is built up as the passive sensor
discovers devices on the wire (or you import an inventory). Until then, detections still run on the
telemetry you send.

---

## Quick reference — ingestion endpoints

| Endpoint | Purpose |
|---|---|
| `POST /api/ingest/telemetry` | Normalized lines from NERVE-PS or your own collector |
| `POST /api/ingest/adapter` | Normalize a third-party sensor alert (Nozomi/Claroty/Dragos/CEF/generic) |
| `GET  /api/ingest/adapters` | List supported third-party vendors |
| `POST /api/ingest` | Bulk-analyze a block of raw logs |
| `POST /api/stream/push` | Push lines onto the live stream |
| `POST /api/reset` | Clear back to empty (fresh mode) or to the demo scenario |
| `GET  /api/connectors` | The connector catalog (Splunk, Sentinel, QRadar, Nozomi, …) |

Full normalized line format: **[TELEMETRY_SCHEMA.md](TELEMETRY_SCHEMA.md)**.
Production deployment (TLS, PostgreSQL, Kubernetes): **[../deploy/README.md](../deploy/README.md)**.
