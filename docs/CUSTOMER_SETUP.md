# RAT Flea Cortex — Customer Setup Guide (POC)

> **Editions:** this is a focused POC runbook for a single evaluation host, shared by both
> editions. For the canonical, edition-aware setup path (Community vs Enterprise, with
> architecture diagrams) start with **[GETTING_STARTED.md](GETTING_STARTED.md)**; to enable
> the Enterprise edition see **[ENTERPRISE.md](ENTERPRISE.md)**.

This guide takes a customer from zero to a running POC on a single evaluation host.

## 1. Prerequisites
- A Linux/macOS/Windows host (laptop, VM, or an isolated OT-DMZ jump box).
- **Either** Docker Engine 24+ with Compose v2, **or** Python 3.11+.
- 2 vCPU / 2 GB RAM is plenty for the POC. No inbound internet access required once built.
- Port **8000** free (change with `CORTEX_PORT`).

## 2. Install

### Docker (recommended)
```bash
unzip nerve-cortex-poc.zip && cd nerve-cortex-poc
docker compose up --build        # first build pulls python:3.12-slim + pip wheels
```
Open http://localhost:8000/ — the console loads with the demo scenario.

### Python (no Docker)
```bash
unzip nerve-cortex-poc.zip && cd nerve-cortex-poc
make install      # or: cd backend && python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
make run          # http://localhost:8000
```

## 3. Verify
```bash
curl -s localhost:8000/api/health          # {"status":"ok", ...}
make test                                   # 6 passing engine tests (Python path)
```
In a browser:
- Console: `http://localhost:8000/`
- Live API demo: `http://localhost:8000/app/api.html`
- API docs: `http://localhost:8000/api/docs`

## 4. Load the customer's own telemetry (optional)
The POC analyses newline-delimited events (see API_REFERENCE.md for the format). To replay a
sample of the customer's logs:
```bash
curl -s -X POST localhost:8000/api/ingest \
  -H 'Content-Type: application/json' \
  --data @payload.json         # {"logs":"...\n...", "replace":true}
```
Export mappings from an existing SIEM/historian to the line format, or ask RAT Flea Cortex for a collector
profile for your environment. Reset anytime with `POST /api/reset`.

## 5. Where to look first
| Goal | Open |
|---|---|
| Executive overview | Command center |
| The cross-domain intrusion story | Incidents → score-100 incident |
| Coverage vs ATT&CK ICS | ATT&CK map |
| Per-sector tuning | Sector view |
| Audit evidence & controls | Compliance |
| Scheduled PDF/CSV | Reports → Schedule export |

## 6. Security notes for the POC
- The POC has **no authentication** and stores analysis **in memory** only — run it on an isolated
  host, not on a production OT network segment, and never expose port 8000 to the internet.
- No data leaves the host; there are no outbound calls.
- For a production pilot, see DEPLOYMENT.md (auth, retention, collectors, high availability).

## 7. Troubleshooting
| Symptom | Fix |
|---|---|
| `port is already allocated` | Set `CORTEX_PORT=8081` (and update the URL) |
| Console loads but tables empty | Hit `POST /api/reset`, then refresh |
| `docker compose` not found | Use the Python path (§2) |
| Pip TLS/proxy errors in a locked-down network | Pre-build the image on a connected host and transfer it |
