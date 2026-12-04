# RAT Flea Cortex — POC Runbook (60-minute customer demo)

This is the script to run a proof-of-concept with a customer. It assumes the stack is
running (`docker compose up --build` → http://localhost:8000).

## 0. Before the session (10 min, once)
- [ ] `docker compose up --build` and confirm http://localhost:8000/ loads the console.
- [ ] Confirm http://localhost:8000/api/health returns `{"status":"ok", ...}`.
- [ ] If the customer provides their own logs, have the file ready (see §6).
- [ ] Decide the lead sector (Water, Energy, Oil & Gas, Rail, Manufacturing).

## 1. Framing (5 min)
> "RAT Flea Cortex has two products on one platform. OT-ASM finds the open doors. Cortex watches who
> walks through them and responds safely. This POC shows Cortex on a demo water & power site."

Show the sidebar groups: Monitor / Assets & hunt / Govern / Platform.

## 2. Command center (5 min)
Open **Command center**. Walk the hero banner and KPIs:
- 1 critical incident, 22 detections (22/23 rules), 15 assets (4 exposed), 84% compliance.
- Detections-by-engine bar — point out **Physics** and **IIoT/IoT** engines no IT SIEM has.

## 3. The incident (10 min) — the heart of the demo
Open **Incidents → the score-100 incident**.
- **Investigator narrative:** a vendor remote session → brute-forced account → PsExec to HMI →
  Modbus write to the boiler PLC → setpoint pushed past its safe limit → S7 logic download,
  CPU stop, firmware, DNP3 restart → safety-controller change → shadow copies wiped.
- **Exposure context:** HMI-01 was flagged internet-exposed by OT-ASM, and that exposure was used.
- **Cyber kill chain:** show both stages light up (Stage 1 IT intrusion → Stage 2 ICS attack).
- **Attack path:** the Purdue-layered graph; numbered steps match the table.
- **Reflex response:** tiers 0–1 ran automatically; approve a **Tier 2** step to show the
  **pre-action simulation** ("blocks 1 of 8 flows; no safety-critical flow cut"); note Tier 3 is
  recommend-only — Cortex never writes to a controller.

## 4. Breadth (10 min)
- **ATT&CK map:** coverage heatmap; grey cells = detection-engineering backlog (honest).
- **Asset inventory:** click HMI-01 → asset record drawer (exposure, CVEs, incidents, detections).
- **Sector view:** switch sectors to show tuned content packs (threats, protocols, playbooks).
- **IIoT/IoT:** point out the MQTT-beaconing and exposed-camera incidents.

## 5. Govern (10 min)
- **Compliance:** filter by **SOC 2** and **IEC 62443**; show control register with evidence and
  one-click remediation tickets.
- **Reports:** switch period Weekly/Monthly/Yearly; **Schedule export** modal (PDF cadence,
  recipients). Copy a Markdown report.
- **ITSM & Audit:** auto-raised change tickets and the decision/audit trail.

## 6. Customer data (10 min, optional)
Ingest the customer's own logs through the API and re-run analysis:
```bash
curl -X POST http://localhost:8000/api/ingest \
  -H 'Content-Type: application/json' \
  -d '{"logs":"<ONE EVENT PER LINE>","replace":true}'
```
Then refresh the console / `GET /api/incidents`. Reset to the demo with `POST /api/reset`.

Log line format (one per line):
```
<ISO8601Z> <SOURCE> key=value ...
# SOURCE ∈ WIN, SYSMON, EDR, DNS, FW, RA, AUTH, ICS, HIST, WIFI, MQTT, IOT
2026-10-25T02:31:09Z ICS proto=modbus src=10.20.4.31 dst=10.50.1.10 func=write register=40012
```

## 7. Close (5 min)
- Recap: exposure → detection → investigation → safe response, in one OT-literate console.
- Next step: scoped pilot replaying the customer's own 30 days of logs (see DEPLOYMENT.md).

## Success criteria to agree up front
- [ ] Cortex correlates the staged intrusion into **one** incident, not scattered alerts.
- [ ] The incident ties an IT compromise to an OT process impact with a kill chain + path.
- [ ] Exposure context changes the score.
- [ ] Response respects OT safety tiers (nothing auto-writes to a controller).
- [ ] Compliance evidence and a scheduled report are produced from live activity.
