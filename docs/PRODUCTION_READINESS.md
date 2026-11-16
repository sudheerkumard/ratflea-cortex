# NERVE Cortex™ — Production Readiness

> Proprietary and unpublished work of Sudheer Kumar; patent application in preparation.

This is the go-live checklist for a customer deployment. The engine, console,
configuration and safety logic are identical between PoC and production — going
live connects real feeds and a durable datastore and turns on the production
posture below.

Run the automated preflight first:

```bash
nervectl check          # rules loaded, store reachable, self-test detections
nervectl onboard        # full guided onboarding report (readiness %)
```

At runtime the platform also preflights on startup. Set `NERVE_ENV=production`
to tighten the checks, and `NERVE_STRICT=1` to **refuse to boot** on a hard
misconfiguration (e.g. auth disabled, CORS `*`).

---

## 1. Security

| Item | How | Gate |
|---|---|---|
| Authentication on | `security.auth.enabled: true` or `NERVE_AUTH_ENABLED=true` | **required** |
| API keys from env | `NERVE_KEY_VIEWER/SOC/RESPONDER/ADMIN` (never in config) | **required** |
| RBAC roles | viewer / analyst / responder / admin (least privilege) | required |
| CORS locked down | `security.cors.allow_origins: ["https://soc.customer"]` (never `*`) | **required** |
| Rate limiting | `security.rate_limit.enabled: true`, `per_min` (or `NERVE_RATE_LIMIT_PER_MIN`) | recommended |
| TLS | terminated at Caddy/ingress (`deploy/Caddyfile`, k8s ingress) | **required** |
| Security headers | sent by the app (HSTS, nosniff, frame-deny, referrer) | automatic |
| Secrets management | env / vault-injected; no secrets committed | **required** |

## 2. Data tier

| Item | How | Gate |
|---|---|---|
| Durable store | `storage.backend: sql` + `DATABASE_URL` (PostgreSQL) or `opensearch` | **required** |
| Retention | `storage.retention_days` to your evidence policy (NERC CIP / NIS2 / 62443) | required |
| Tamper-evident audit | `security.audit.tamper_evident: true` | required |
| Backups | customer DB/volume backup policy | required |
| Encryption at rest | customer volume/DB layer (AES-256) | **required** |

## 3. Ingestion & sensors

| Item | How |
|---|---|
| Streaming source | `ingestion.source: syslog` \| `mqtt` \| `kafka` (or HTTP push / adapters) |
| Third-party sensors | `POST /api/ingest/adapter` (Nozomi / Claroty / Dragos / CEF / generic) |
| Sensor registry | register each NERVE-PS / feed during `nervectl onboard` |
| Passive-only on safety segments | SPAN/TAP + data-diode uplink for SIS/signalling |

## 4. Detection & intel

| Item | How |
|---|---|
| Physics models commissioned | tune `config/engine/physics.yaml` to each plant's envelopes |
| Threat-intel feeds | wire live loaders into the scheduler; `NERVE_INTEL_REFRESH_SEC` |
| Coverage baseline | capture at onboarding; track the ATT&CK-ICS / threat-informed score |
| Safety invariants | `safety.controller_write: forbidden`, `max_autonomous_tier` — **do not weaken** |

## 5. Observability

| Item | How |
|---|---|
| Health / readiness | `GET /api/health`, `GET /api/ready` (k8s probes) |
| Version | `GET /api/version` |
| Metrics | `GET /metrics` (Prometheus); scrape + alert on `nerve_up`, `nerve_store_ready` |
| Structured logs | `NERVE_LOG_JSON=1`, `NERVE_LOG_LEVEL` |
| Audit export | `GET /api/store/audit`, compliance bundle `GET /api/compliance/export` |

## 6. Compliance

- Export a mapped, hashed evidence bundle per framework:
  `GET /api/compliance/export?framework=IEC%2062443&fmt=html` or
  `nervectl export-compliance --framework "NERC CIP" --fmt md -o evidence.md`.
- Each control is linked to the live detections that evidence it (via IEC 62443
  SR tags), plus the audit excerpt and coverage score, under a SHA-256 manifest.

## 7. Go-live gate

- [ ] `nervectl check` → READY
- [ ] `nervectl onboard` → 100% (or documented, accepted warnings)
- [ ] `NERVE_ENV=production` preflight → no issues
- [ ] Auth + RBAC + CORS + TLS verified from an external client
- [ ] Durable store writing and surviving a restart
- [ ] `/metrics` scraped; alerts on `nerve_up == 0` and `nerve_store_ready == 0`
- [ ] Compliance evidence bundle generated and reviewed
- [ ] Safety invariants verified unchanged (`nervectl status` shows `controller_write=forbidden`)
