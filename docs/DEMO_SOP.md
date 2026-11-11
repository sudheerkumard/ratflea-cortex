# NERVE Cortex™ — Customer Demo SOP (step by step)

> Proprietary. © 2026 Sudheer Kumar. All rights reserved. CONFIDENTIAL.
> Goal: get the demo running on your laptop and walk a customer through NERVE Cortex in ~15 minutes. Any SE can follow this cold.

---

## Part A — One-time setup (do this before the meeting)

**A0. Prerequisites**
- Docker Desktop installed and **running**. Git installed. Chrome/Edge. ~2 GB free disk. Port **8000** free.

**A1. Get the code**
```powershell
git clone https://github.com/sudheerkumard/NERVE-Cortex.git
cd NERVE-Cortex
```

**A2. Build the image**
```powershell
docker compose build
```
Corporate TLS proxy (`CERTIFICATE_VERIFY_FAILED`) → set trusted hosts first (PowerShell):
```powershell
$env:PIP_TRUSTED_HOST = "pypi.org files.pythonhosted.org"
docker compose build
```
Air-gapped → run `scripts/build_wheelhouse.sh` on a connected machine first (see `docs/DEPLOYMENT.md`).

**A3. Start it**
```powershell
docker compose up -d
```

**A4. Verify healthy**
- http://localhost:8000 → **Command center** loads.
- http://localhost:8000/api/health → `{"status":"ok"...}`.
- `docker compose ps` → `nerve-cortex` is **healthy**.

**A5. Pre-demo polish**
- Full-screen the browser; close other tabs. On **Command center** pick the **Demo scenario** matching the prospect's industry.

---

## Part B — The 15-minute walkthrough (click + say)

Story arc: **see everything → drill into one case → show we respond safely → prove coverage.**

1. **Command center** — *"One pane for IT, OT and IIoT, 24/7."* Point to the 24h severity band, sensors online, open incidents.
2. **Live alerts** — *"Every detection the moment it fires."* Filter **Critical**; note correlated alerts roll into incidents.
3. **Incidents** — *"Cases, not alerts."* Open the critical incident; show kill chain + Purdue attack path + correlation.
4. **AI Intelligence / Cortex AI** — *"Explainable OT-aware copilot."* Show the plain-English summary and recommended next action.
5. **Automation / Reflex SOAR** — *the differentiator.* Safety tiers, pre-action simulation, controller-write ban — no update can weaken them.
6. **Network map** — *"See the plant like an attacker."* Purdue topology, exposed nodes, IT/OT boundary; built passively.
7. **Coverage & efficacy** — *the proof; spend time here.* Score, ATT&CK ICS %, adversary-playbook %, capability matrix vs competitors.
8. **Threat intel + Threat hunting** — *"Intel that maps to detection."* Actor→TTP→coverage; a couple of hunts.
9. **Compliance + Reports** — *board story.* IEC 62443 / NERC CIP mapping; CISO dashboard.
10. **Platform / Integrations / Collection** — *extensibility + moat.* Connector marketplace, sensors, config-driven + LLM-updatable engine.

**Close:** back to **Coverage & efficacy** — *"One proprietary platform — detect, decide, respond safely — across IT, OT and IIoT."*

---

## Part C — Tailor live
Use the **Demo scenario** dropdown on Command center to switch sector mid-demo to the prospect's industry.

## Part D — Reset & teardown
- Reset between demos: refresh the browser. Stop: `docker compose down`. Restart: `docker compose up -d`.

## Part E — Troubleshooting
| Symptom | Fix |
|---|---|
| `port is already allocated` | Set `CORTEX_PORT` in `.env` or free port 8000. |
| Build cert error | `$env:PIP_TRUSTED_HOST="pypi.org files.pythonhosted.org"` then rebuild. |
| Blank / stale page | Hard refresh (Ctrl+F5). |
| Container not `healthy` | `docker compose logs cortex`. |
| No internet on site | Pre-build via `scripts/build_wheelhouse.sh`. |

---
*Rehearse once end-to-end before the first customer. The full click-path is live at http://localhost:8000.*
