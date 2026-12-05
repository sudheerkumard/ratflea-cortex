# RAT Flea Cortex™ — Installation & Setup SOP

> Open-core · © 2026 Sudheer Kumar · Community (Apache-2.0) + Enterprise
> **Audience:** deployment analyst / field engineer. **Goal:** stand up RAT Flea Cortex in a customer environment from zero, with all config, and validate it — in about 60–90 minutes.
> **Document control:** v2.1 · applies to product repo `ratflea-cortex/` (image `ratflea-cortex:2.1`).
>
> **Editions:** this SOP is the step-by-step field procedure shared by both editions. For
> the canonical, edition-aware overview (Community vs Enterprise + architecture diagrams)
> see **[GETTING_STARTED.md](GETTING_STARTED.md)**; to turn on Enterprise, **[ENTERPRISE.md](ENTERPRISE.md)**.

---

## 0. How to use this SOP
Work top to bottom. Every step has **Action** (what to run/edit), **Expected** (what you should see), and a **✅ Checkpoint**. Do not skip a checkpoint. If a checkpoint fails, go to **§12 Troubleshooting** before continuing. Text in `monospace` is literal.

---

## 1. What you are installing
One self-contained platform: a config-driven detection+response **engine** (Python/FastAPI), the **console** UI, and the **unified config** (`/config`) that is the single source of truth. Everything the engine runs — rules, playbooks, connectors, scenarios, safety limits — comes from `/config`, so setup is mostly **configuration, not coding**.

```
customer telemetry ──► RAT Flea Cortex engine (parse→detect→correlate→respond) ──► console + REST API
                         ▲
                         └── /config  (YAML single source of truth)
```

---

## 2. Prerequisites & pre-engagement checklist
Confirm ALL before you start. Capture answers in the customer intake sheet.

**Host (one of):**
- [ ] Linux host or VM: **4 vCPU / 8 GB RAM / 100 GB disk** (POC/single site). Production/multi-site: 8+ vCPU / 32+ GB / fast disk.
- [ ] **Docker Engine 24+** and **Docker Compose v2** installed (`docker --version`, `docker compose version`), OR **Python 3.12+** for the non-Docker path.

**Network & access:**
- [ ] A **SPAN/mirror port or network TAP** available for passive OT capture (see passive-sensor spec), or agreed log/API sources.
- [ ] Outbound egress for the install host to pull the image/deps (or an **air-gapped** bundle — §3 Option C).
- [ ] Port **8000/tcp** free on the host (or pick another with `CORTEX_PORT`).
- [ ] Customer sign-off that collection is **passive/read-only** (no active scanning of controllers).

**Data sources (gather connection details):**
- [ ] OT sensors (Nozomi/Claroty/Cyber Vision) API/syslog endpoints, if ingesting.
- [ ] Syslog/CEF source IPs, SIEM (Splunk/Sentinel) API, EDR, identity, firewall.
- [ ] ITSM (ServiceNow/Jira) + GRC endpoints and API tokens, if used.

**Customer context (for config):**
- [ ] Site/tenant name, sector (water/energy/oil&gas/rail/mfg), asset list or CMDB export, Purdue zones.

✅ **Checkpoint 2:** every box above is ticked or has an agreed exception.

---

## 3. Choose a deployment option
| Option | When | Go to |
|---|---|---|
| **A — Docker (recommended)** | Standard customer host with Docker | §4 → §5 → §6A |
| **B — Local Python** | No Docker; evaluation laptop/VM | §4 → §5 → §6B |
| **C — Air-gapped** | Isolated OT network, no egress | §3C then §5 → §6A |

**§3C air-gapped prep (do on a connected machine):**
```bash
# On a connected build host:
docker compose -f ratflea-cortex/docker-compose.yml build
docker save ratflea-cortex:2.1 -o ratflea-cortex-2.1.img
# Transfer ratflea-cortex-2.1.img + the whole ratflea-cortex/ folder on approved media.
# On the air-gapped host:
docker load -i ratflea-cortex-2.1.img
```
Then continue at §5 (the `config/` folder is live-mounted, so no rebuild is needed to edit it).

---

## 4. Get the package and verify
**Action:**
```bash
# Copy ratflea-cortex.zip to the host, then:
unzip ratflea-cortex.zip
cd ratflea-cortex
ls config backend frontend docker-compose.yml LICENSE
```
**Expected:** you see `config/ backend/ frontend/ docker-compose.yml LICENSE`.

✅ **Checkpoint 4:** `cat config/nerve.config.yaml | head` shows the open header and `product: name: RAT Flea Cortex`.

---

## 5. Customise the unified config (the only editing you must do)
All files are under `config/`. Edit with any text editor. **Validate after every change** (§7 uses `nervectl validate`).

### 5.1 Branding, site and engine — `config/nerve.config.yaml`
Change only the marked lines for the customer:
```yaml
product:
  vendor: Sudheer Kumar          # leave as owner
  version: 1.0.0
branding:
  site: "<CUSTOMER SITE NAME>"   # e.g. "Acme Water — Plant 3"
  primary_accent: "#1178c4"      # optional: customer brand colour
engine:
  default_scenario: water-intrusion   # or energy-substation / rail-signalling …
  correlation_window_hours: 72
```

### 5.2 Safety — `config/nerve.config.yaml` → `safety:` **(review, do NOT weaken)**
```yaml
safety:
  max_autonomous_tier: 1       # tiers <= this run without approval. Keep at 1 unless customer explicitly raises
  controller_write: forbidden  # PROTECTED — never change. The engine refuses to write to L0–1 controllers
  pre_action_simulation: true
```
> ⚠️ `controller_write: forbidden` and `max_autonomous_tier` are **protected invariants**. The validator rejects any update that weakens them. Do not edit without written customer safety sign-off.

### 5.3 Feature flags — `config/nerve.config.yaml` → `feature_flags:`
Turn capabilities on/off per the customer's licensed tier (all `true` by default): `ai_intelligence`, `predictive_forecast`, `secure_remote_access`, `zones_segmentation`, `vulnerability_management`, `threat_intel`, `hyperautomation`, `ciso_dashboard`, `plugin_marketplace`.

### 5.4 Connectors — `config/connectors/plugins.yaml`
For each tool the customer uses, set `status: Connected` (and add new rows with the same shape). Example:
```yaml
  - { category: "Log & telemetry", name: "Splunk Enterprise / ES", direction: bi, method: "HEC API · syslog", status: Connected }
  - { category: "OT / ICS sensors", name: "NERVE-PS passive sensor", direction: in,  method: "SPAN / TAP", status: Connected }
```

### 5.5 Scenarios — `config/scenarios/scenarios.yaml`
Keep the demo scenarios for the POC readout. For production, you may remove non-relevant sectors; keep at least one matching the customer's sector as `default_scenario` in 5.1.

### 5.6 Rules, playbooks, compliance
`config/engine/rules.yaml`, `engine/playbooks.yaml`, `compliance/frameworks.yaml` ship complete. **Do not hand-edit rules** — add or change them with `nervectl` (§8.3) so they are schema-validated.

✅ **Checkpoint 5:** your edits are saved; YAML still parses (`python3 -c "import yaml;yaml.safe_load(open('config/nerve.config.yaml'))"` prints nothing / no error).

---

## 6. Install and start

### 6A. Docker (recommended)
**Action:**
```bash
cd ratflea-cortex
docker compose up --build -d        # -d = background
docker compose ps                   # confirm 'nerve-cortex' is Up (healthy)
```
**Expected:** container `nerve-cortex` is `Up` and healthchecks pass within ~30 s. The `./config` folder is **live-mounted**, so later config edits + a reload (§8.3) apply without a rebuild.

### 6B. Local Python (no Docker)
**Action:**
```bash
cd ratflea-cortex
make install          # creates backend/.venv and installs deps
make run              # starts API + console on :8000  (Ctrl-C to stop)
# or: CORTEX_PORT=8080 ./scripts/run_local.sh
```
**Expected:** `Uvicorn running on http://0.0.0.0:8000`.

✅ **Checkpoint 6:** open `http://<host>:8000/` — the RAT Flea Cortex console loads.

---

## 7. Validate the install (do not skip)
Run each check; all must pass.

```bash
# 1) Service health
curl -s localhost:8000/api/health
#   -> {"status":"ok", ... "events":.. "alerts":.. "incidents":..}

# 2) Config loaded from /config (single source of truth)
curl -s localhost:8000/api/config | python3 -m json.tool | head -20
#   -> product.name "RAT Flea Cortex", counts.rules >= 60, your site in branding

# 3) Engine is running the rule set
curl -s localhost:8000/api/engine/rules | python3 -c "import sys,json;print('rules',json.load(sys.stdin)['count'])"
#   -> rules 62 (or more)

# 4) Backend self-test
make test        # (Docker: docker compose exec cortex pytest -q)
#   -> all tests pass

# 5) Engine control CLI  (Docker, any OS incl. Windows PowerShell)
docker compose exec cortex python nervectl status
docker compose exec cortex python nervectl validate
#   -> status prints counts + safety (controller_write=forbidden); validate -> OK
#   Local Python instead: from backend/ with the venv active, run  python nervectl status
```
✅ **Checkpoint 7:** health ok, config shows the customer site, rules ≥ 60, tests pass, `nervectl validate` says OK.

---

## 8. Onboard data sources

### 8.1 Passive OT capture
Configure the switch **SPAN/mirror** to the sensor/host NIC, or install a **TAP** (read-only). Confirm traffic is arriving (see §8.4). No active scanning.

### 8.2 Logs, API and streams
Point sources at the host: syslog/CEF to UDP/TCP **514**; configure API/HEC pulls, Kafka or MQTT per the connector's `method`. Mark each connector `Connected` in `config/connectors/plugins.yaml` (§5.4) or via the console **Integrations** marketplace (click **Connect**).

### 8.3 Apply config changes / add rules without downtime
```bash
cd backend
nervectl reload                      # apply any /config edits
nervectl add-plugin my_connector.json   # add a connector (schema-validated)
nervectl add-rule my_rule.json          # add a detection rule (schema-validated)
# or over HTTP:
curl -s -X POST localhost:8000/api/engine/reload
```
Rule/connector JSON shape is in `docs/LLM_UPDATE.md` and `docs/API_REFERENCE.md`.

### 8.4 Confirm telemetry is flowing
```bash
curl -s localhost:8000/api/overview | python3 -c "import sys,json;d=json.load(sys.stdin);print('events',d['events'],'alerts',d['alerts'])"
```
In the console, open **Data & ingestion** and **Collection & sensors** — sources show **healthy** and EPS > 0.

✅ **Checkpoint 8:** at least one live source shows healthy with non-zero EPS.

---

## 9. Onboard customer assets & safety
1. **Assets / zones:** import the customer asset list / CMDB export into the asset graph (via connector or provided loader); verify Purdue levels and criticality in **Asset inventory** and **Zones & segmentation**.
2. **Safe envelopes & baselines:** in **Tuning & baselines**, review learned process envelopes and UEBA baselines; have the plant engineer **approve** each before it enforces. Set a learning period for new assets.
3. **Safety review:** with the customer safety owner, confirm `max_autonomous_tier` and that controller-write is forbidden (§5.2). Record sign-off.

✅ **Checkpoint 9:** assets visible with correct zones; critical baselines approved; safety sign-off recorded.

---

## 10. Tune, baseline and prove detections
1. Load the sector scenario to confirm the pipeline end-to-end:
   `curl -s -X POST localhost:8000/api/scenario/<sector-key>` (e.g. `energy-substation`, `rail-signalling`), then open **Incidents** — an incident with a kill chain and attack path appears.
2. In **Tuning & baselines**, set **maintenance windows** for known jobs and accept any **suggested thresholds** to cut false positives.
3. Reset to live monitoring: `curl -s -X POST localhost:8000/api/reset`.

✅ **Checkpoint 10:** a test scenario produces a correct incident; maintenance windows set.

---

## 11. Go-live checklist & handover
- [ ] Health, config, rules, tests all green (§7).
- [ ] Live sources healthy; passive capture confirmed read-only.
- [ ] Assets/zones loaded; critical baselines approved; **safety sign-off** on file.
- [ ] **SIEM health** shows headroom; no data-loss alarms.
- [ ] Compliance pack mapped to customer frameworks; first report generated:
      `curl -s "localhost:8000/api/reports/executive?period=Monthly&fmt=markdown"`.
- [ ] ITSM/GRC two-way sync tested (if in scope).
- [ ] **Production hardening done** (§13) — auth, TLS, backups.
- [ ] Analyst walkthrough delivered; access handed over.

✅ **Checkpoint 11:** customer accepts go-live; record date/owner.

---

## 12. Rollback / uninstall
```bash
# Docker:
docker compose down                 # stop (keeps config on host)
docker compose down -v              # stop + remove volumes
# Local:  Ctrl-C the uvicorn process; remove backend/.venv with `make clean`
# Revert a bad config change:  restore the previous config/ folder, then nervectl reload
```
Config lives in `./config` on the host, so a rollback never loses customer settings.

---

## 13. Production hardening (required before true production)
This build ships without auth for fast evaluation. Before production:
- [ ] Put RAT Flea Cortex behind a reverse proxy (nginx/Traefik) with **TLS**; do not expose :8000 directly.
- [ ] Add **OAuth2/OIDC SSO + RBAC** in front of the API/console.
- [ ] Restrict the Docker network; bind to internal interfaces only.
- [ ] Back up the `config/` folder and the data lake; set retention per `nerve.config.yaml`.
- [ ] For OT, prefer **air-gapped/on-prem** (§3C) and a **data-diode** uplink from sensors.

---

## 14. Troubleshooting
| Symptom | Likely cause | Fix |
|---|---|---|
| Console/API won't load | Port busy / container not up | `docker compose ps`; free 8000 or set `CORTEX_PORT`; `docker compose logs cortex` |
| `rules 0` or defaults, site not shown | Config not found | Confirm `NERVE_CONFIG_DIR=/srv/config` (Docker) and `./config` mounted; `nervectl status` |
| `nervectl validate` fails | Bad YAML / rule | It names the file+field; fix and re-run; never bypass validation |
| Update rejected: "protected safety invariant" | Edit touched `controller_write`/`max_autonomous_tier` | Intended — do not weaken; get safety sign-off to change tier only |
| No events/EPS | SPAN/syslog not arriving | Check mirror config, source IPs, firewall; `tcpdump` on the capture NIC |
| Healthcheck failing | Backend error | `docker compose logs cortex` / uvicorn console output; re-run `make test` |

---

## Appendix A — Config file reference
| File | Edit for setup? | Purpose |
|---|---|---|
| `config/nerve.config.yaml` | **Yes** | Product/branding/site, engine, **safety**, feature flags, update policy |
| `config/connectors/plugins.yaml` | **Yes** | Connector marketplace — mark customer tools Connected |
| `config/scenarios/scenarios.yaml` | Optional | Demo/replay scenarios |
| `config/engine/rules.yaml` | via nervectl only | Detection rules (62) |
| `config/engine/playbooks.yaml` | via nervectl only | Reflex playbooks + safety tiers |
| `config/compliance/frameworks.yaml` | Optional | Framework posture + controls |

## Appendix B — Endpoint cheat-sheet
`/` console · `/api/docs` OpenAPI · `/api/health` · `/api/config` · `/api/overview` · `/api/incidents` · `/api/engine/rules` · `/api/engine/reload` · `/api/engine/update` · `/api/scenario/{key}` · `/api/ask` · `/api/reports/{executive|compliance|incidents}?period=&fmt=`.

## Appendix C — nervectl cheat-sheet
`nervectl status` · `validate` · `rules [--engine NAME]` · `add-rule FILE.json` · `add-plugin FILE.json` · `reload`.

## Appendix D — Sign-off
| Item | Name | Date |
|---|---|---|
| Install validated (§7) | | |
| Safety review (§9) | | |
| Go-live accepted (§11) | | |
