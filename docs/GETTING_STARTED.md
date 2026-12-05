<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Sudheer Kumar
-->

# Getting Started — First-Time Setup

**RAT Flea Cortex** — OT / IIoT / IoT SIEM + SOAR. One platform, from the wire to the decision.
Open-core: **Community Edition** (Apache-2.0, free) and **Enterprise Edition** (licensed).

This is the **front-door guide**. It takes you from a clean machine to a running,
secured, logged-in instance in about 10 minutes — and shows how the **Community** and
**Enterprise** editions are set up (they share one install; Enterprise is a licence
switch). It then points you to the deeper docs for anything you want to go further on.

> **TL;DR — with login (recommended)**
> ```bash
> git clone https://github.com/sudheerkumard/ratflea-cortex.git ratflea-cortex
> cd ratflea-cortex
> # Windows (PowerShell):
> powershell -ExecutionPolicy Bypass -File scripts\windows\start.ps1
> # macOS / Linux:
> ./scripts/start.sh
> # open http://localhost:8000  →  sign in: admin / Nerve@Admin#2026
> ```
> The launcher generates a JWT secret, enables login, and starts the stack. For a **no-login demo**
> instead, run it with `-Demo` (Windows) or `--demo` (macOS/Linux) — the console opens directly with a
> “DEMO MODE” banner. Full auth guide: **[docs/AUTHENTICATION.md](AUTHENTICATION.md)**.
>
> Then jump to **[Step 5 — Change the default passwords](#step-5--change-the-default-passwords-do-this-first)**.

---

## Contents

1. [What you get](#1-what-you-get)
- [Architecture & editions](#architecture--editions)
2. [Prerequisites](#2-prerequisites)
3. [Path A — Docker (recommended)](#3-path-a--docker-recommended)
4. [Path B — Local Python (for development)](#4-path-b--local-python-for-development)
5. [Step 5 — Change the default passwords (do this first)](#step-5--change-the-default-passwords-do-this-first)
6. [First-run health check](#6-first-run-health-check)
7. [Signing in & the four roles](#7-signing-in--the-four-roles)
8. [Connect your first data](#8-connect-your-first-data)
9. [Hardening for production](#9-hardening-for-production)
10. [Production deployment](#10-production-deployment)
11. [Enterprise SSO (OpenID Connect)](#11-enterprise-sso-openid-connect)
- [Enabling the Enterprise edition](#enabling-the-enterprise-edition)
12. [Everyday operations (nervectl)](#12-everyday-operations-nervectl)
13. [Troubleshooting](#13-troubleshooting)
14. [Where to go next](#14-where-to-go-next)

---

## 1. What you get

A single service that serves **both** the API and the web console on one port:

| URL | What it is |
|-----|------------|
| `http://localhost:8000/login` | Sign-in page (local login, SSO, or read-only demo) |
| `http://localhost:8000/` | Console — command center, alerts, incidents, ATT&CK map, hunting |
| `http://localhost:8000/api/docs` | Interactive OpenAPI (Swagger) reference |
| `http://localhost:8000/api/health` | Liveness probe (used by Docker/K8s health checks) |

Out of the box, the engine runs against built-in sample telemetry so you can see
detections, incidents, and compliance evidence immediately — **no data onboarding
required for the first run.**

> **Compatibility note.** The product is branded *RAT Flea Cortex*, but the
> infrastructure identifiers are intentionally unchanged: environment variables
> are `NERVE_*`, the CLI is `nervectl`, the config file is `config/nerve.config.yaml`,
> and the passive sensor is `NERVE-PS`. Scripts and integrations written against
> earlier builds keep working.

---

## Architecture & editions

RAT Flea Cortex is **open-core**. The whole detect → investigate → respond platform
is open source (Community); the Enterprise edition adds the capabilities large,
multi-site and regulated operators need. **It is one codebase and one install** —
Enterprise is turned on by a licence switch, not a separate product.

### Platform architecture

![RAT Flea Cortex platform architecture](img/architecture.png)

Collection (read-only `NERVE-PS`) → ingest & protocol DPI → the detection engine →
agentic AI → OT-safe response → console & API, all driven by one config plane and
wrapped by a security/data plane. Every stage ships in Community.

### Community vs Enterprise

![RAT Flea Cortex editions (open-core)](img/editions-architecture.png)

| | **Community Edition** | **Enterprise Edition** |
|---|---|---|
| **Licence** | Apache-2.0 (free, open source) | Commercial licence |
| **Scope** | Full single-site platform | Everything in Community **+** scale, governance, integration |
| **Who it's for** | One plant / team, PoC, homelab, air-gapped site | Multi-site estates, regulated operators, MSSPs |
| **Setup** | `docker compose up` or `make run` | Same install **+** `nervectl edition set Enterprise` (and a licence) |
| **Added features** | — | Compliance & GRC · Multi-site fleet · Private AI Copilot (P0); Threat Intel, SIEM/XDR bridge, Privileged Access, Exposure & Paths (P1) |
| **Visibility** | Enterprise features are **listed but locked** in the console, so you can see and preview them | Same views, unlocked with live data |

You do **not** reinstall or migrate to move between editions — the data, config and
pipelines are identical. See [Enabling the Enterprise edition](#enabling-the-enterprise-edition).

### Deployment topology

![RAT Flea Cortex deployment topology](img/deployment-topology.png)

- **Community** runs as **one self-contained node per site** (one container or one
  venv), serving the API + console on port 8000. Ideal for a single plant and fully
  air-gap capable.
- **Enterprise** adds a **central, highly-available management plane** (clustered API +
  PostgreSQL + OpenSearch) over many sites, each running an edge collector. It rolls
  risk up across the estate, correlates campaigns across plants, and hosts the
  Enterprise modules. Per-region data residency is preserved.

---

## 2. Prerequisites

**Path A — Docker (recommended for everyone):**
- Docker Engine 24+ and the Docker Compose plugin (`docker compose version`)
- One free TCP port (default `8000`)
- ~1 GB RAM, ~2 GB disk for the image

**Path B — Local Python (for contributors/hacking on the code):**
- Python **3.12+** (`python3 --version`)
- `pip` and `venv`
- A POSIX shell (Linux/macOS) or WSL2 on Windows

Supported hosts: Linux, macOS, and Windows (via Docker Desktop or WSL2).
The stack is air-gap friendly — nothing phones home.

---

## 3. Path A — Docker (recommended)

```bash
# 1. Get the code
git clone https://github.com/sudheerkumard/ratflea-cortex.git ratflea-cortex
cd ratflea-cortex

# 2. (optional) create your env file — defaults work for a local trial
cp .env.example .env

# 3. Build and run the whole stack
docker compose up --build
```

When you see the healthcheck go green, open **http://localhost:8000**. With the plain
`docker compose up` above, auth is **off** by default, so the console opens directly in demo mode (with a
“DEMO MODE” banner). To require a login, use the launcher (`scripts\windows\start.ps1` /
`./scripts/start.sh`) or set `NERVE_AUTH_ENABLED=true` in a `.env` file — see
**[docs/AUTHENTICATION.md](AUTHENTICATION.md)**. Once login is on, the console redirects to
**`/login`**.

To run it in the background and follow logs:

```bash
docker compose up --build -d
docker compose logs -f cortex
```

Stop it with `docker compose down`.

The `./config` directory is live-mounted into the container, so configuration
edits (and any changes made through the LLM-update workflow) persist on the host.

> **Change the port?** Set `CORTEX_PORT` in `.env`, or edit the `ports:` mapping in
> `docker-compose.yml` (e.g. `"9000:8000"`).

---

## 4. Path B — Local Python (for development)

```bash
# From the repo root
make install      # creates backend/.venv and installs dependencies
make run          # starts the API + console at http://localhost:8000
```

`make run` launches uvicorn with `--reload`, so code edits restart the server.

Other handy targets:

```bash
make test         # run the full engine test suite (expect: all pass)
make demo         # print the key endpoints to try
make clean        # remove the venv and caches
```

Equivalent manual commands, if you prefer not to use `make`:

```bash
cd backend
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

---

## Step 5 — Change the default passwords (do this first)

The repo ships with **demo credentials so you can log in immediately**. They are
public knowledge — treat any instance still using them as unauthenticated.

| Username | Password | Role |
|----------|----------|------|
| `admin` | `Nerve@Admin#2026` | admin |
| `analyst` | `Nerve@Analyst#2026` | analyst |
| `responder` | `Nerve@Responder#2026` | responder |
| `viewer` | `Nerve@Viewer#2026` | viewer |

**Rotate them before exposing the instance to anyone else.**

**Recommended (Docker, any OS incl. Windows PowerShell)** — run `nervectl` inside the container:
```bash
docker compose exec cortex python nervectl user passwd admin
# you'll be prompted for the new password
```
If the container isn't running yet, use a throwaway one:
```bash
docker compose run --rm cortex python nervectl user passwd admin
```

Add a real user and disable the demo accounts you don't need:
```bash
docker compose exec cortex python nervectl user add alice --role responder --name "Alice Ng" --email alice@acme.com
docker compose exec cortex python nervectl user disable analyst
docker compose exec cortex python nervectl user list
```

<details><summary>Running without Docker (local Python)</summary>

```bash
# macOS / Linux:
cd backend && . .venv/bin/activate
python nervectl user passwd admin

# Windows (PowerShell):
cd backend; .\.venv\Scripts\Activate.ps1
python nervectl user passwd admin
```
Note: `./nervectl` (bare) only works from a Unix shell; `python nervectl` works everywhere.
</details>

Passwords are stored as **PBKDF2-HMAC-SHA256** hashes in
`config/engine/users.yaml` — never in plaintext.

---

## 6. First-run health check

Confirm the engine is healthy and the configuration is valid:

```bash
# Docker (any OS): prefix each with  docker compose exec cortex python
# Local Python:    run from backend/ with the venv active, as  python nervectl …

docker compose exec cortex python nervectl status     # version, edition, license, engines loaded
docker compose exec cortex python nervectl validate   # schema-validate config/nerve.config.yaml
docker compose exec cortex python nervectl check       # end-to-end self-test against sample telemetry
docker compose exec cortex python nervectl onboard     # readiness report + baseline ATT&CK-ICS coverage
```

And from any HTTP client:

```bash
curl -s http://localhost:8000/api/health         # {"status":"ok", ...}
curl -s http://localhost:8000/api/overview        # live posture summary
```

If `status` reports **Community Edition · Apache-2.0** and `check` passes, you're up.

---

## 7. Signing in & the four roles

Open **http://localhost:8000/login** and sign in with a local account, your SSO
provider (if configured — see §11), or the one-click **read-only demo** button
(when `NERVE_DEMO_LOGIN=true`).

RBAC uses four least-privilege roles, each a superset of the one before:

| Role | Can do |
|------|--------|
| `viewer` | Read dashboards, alerts, incidents, reports |
| `analyst` | + run searches, triage alerts, start investigations |
| `responder` | + approve/execute OT-safe response actions |
| `admin` | + manage users, config, integrations, feeds |

Sessions are stateless **JWTs (HS256)** signed with `NERVE_JWT_SECRET`.
Full details: [`docs/AUTHENTICATION.md`](AUTHENTICATION.md).

---

## 8. Connect your first data

The first run uses built-in sample telemetry. When you're ready for real data:

1. **Register a sensor / log source.** The passive sensor is `NERVE-PS` (SPAN/TAP,
   read-only). See [`docs/NERVE_PASSIVE_SENSOR_SPEC.md`](NERVE_PASSIVE_SENSOR_SPEC.md).
2. **Point your sources at the collector** (syslog, Kafka, MQTT/OPC-UA taps, or
   HTTP push), and map fields to the unified schema —
   [`docs/TELEMETRY_SCHEMA.md`](TELEMETRY_SCHEMA.md).
3. **Learn a baseline** from a quiet window so anomaly engines know "normal":
   ```bash
   nervectl baseline-learn /path/to/logs.ndjson --apply
   ```
   Guide: [`docs/BASELINING.md`](BASELINING.md).
4. **Load threat intel** (STIX/TAXII/MISP) and check coverage:
   ```bash
   nervectl intel
   ```
5. **Assess segmentation** against your zone/conduit model:
   ```bash
   nervectl segmentation
   ```

Full onboarding walkthrough: [`docs/CUSTOMER_SETUP.md`](CUSTOMER_SETUP.md).

---

## 9. Hardening for production

The local trial runs open on purpose. **Before any shared or customer deployment**,
set these in your `.env` (generate every secret with `openssl rand`):

```bash
# Sign session tokens — REQUIRED (sessions reset on restart without it)
NERVE_JWT_SECRET=$(openssl rand -hex 32)
NERVE_JWT_TTL=28800                      # 8h session lifetime

# Enforce API-key + RBAC auth on the API
NERVE_AUTH_ENABLED=true

# Turn OFF the one-click demo login in production
NERVE_DEMO_LOGIN=false

# Lock CORS to your real origin
NERVE_CORS_ORIGINS=https://soc.customer.example

# Per-role API keys (one each) — generate with: openssl rand -hex 24
NERVE_KEY_VIEWER=...
NERVE_KEY_SOC=...
NERVE_KEY_RESPONDER=...
NERVE_KEY_ADMIN=...
```

Production hardening checklist:

- [ ] `NERVE_JWT_SECRET` set to a 32-byte random value
- [ ] `NERVE_AUTH_ENABLED=true`
- [ ] `NERVE_DEMO_LOGIN=false`
- [ ] Default demo users rotated or disabled (§5)
- [ ] `NERVE_CORS_ORIGINS` restricted to your hostname
- [ ] TLS terminated in front of the API (see §10)
- [ ] Durable storage tier enabled (`NERVE_STORE=sql` + `DATABASE_URL`)
- [ ] Evidence retention set (`RETENTION_DAYS`) to meet NERC CIP / NIS2
- [ ] Secrets kept out of git (use `.env`, never commit real values)

`nervectl check` will warn you if auth is still disabled.
Reference: [`docs/PRODUCTION_READINESS.md`](PRODUCTION_READINESS.md).

---

## 10. Production deployment

### Docker Compose (TLS + auth + PostgreSQL)

`deploy/docker-compose.prod.yml` runs the hardened stack: **Caddy** terminates
HTTPS (auto Let's Encrypt, or an internal CA for air-gapped sites) and reverse-
proxies to the API; auth is on; state persists in PostgreSQL.

```bash
cd deploy
cp ../.env.example .env
# edit .env: set NERVE_DOMAIN, DB_PASSWORD, NERVE_JWT_SECRET, NERVE_KEY_* ...
docker compose -f docker-compose.prod.yml up -d
```

The API is **not** published to the host in this profile — only Caddy reaches it.
Browse to `https://<NERVE_DOMAIN>/`.
TLS and air-gap notes: [`deploy/Caddyfile`](../deploy/Caddyfile),
[`docs/DEPLOYMENT.md`](DEPLOYMENT.md).

### Kubernetes

A starter manifest is provided:

```bash
kubectl apply -f deploy/kubernetes/nerve-cortex.yaml
```

Set the `NERVE_*` secrets as a `Secret` and front the Service with your ingress /
TLS of choice. See [`docs/DEPLOYMENT.md`](DEPLOYMENT.md).

---

## 11. Enterprise SSO (OpenID Connect)

Local accounts and SSO can run side by side. To enable OIDC (Entra ID, Okta,
Keycloak, …), set in `.env`:

```bash
NERVE_OIDC_ENABLED=true
NERVE_OIDC_ISSUER=https://login.microsoftonline.com/<tenant>/v2.0
NERVE_OIDC_CLIENT_ID=...
NERVE_OIDC_CLIENT_SECRET=...
NERVE_OIDC_REDIRECT_URI=https://soc.customer.example/api/auth/oidc/callback
```

Register the redirect URI with your IdP, map group claims to the four roles, and
the **Sign in with SSO** option appears on the login page.
Details: [`docs/AUTHENTICATION.md`](AUTHENTICATION.md).

---

## Enabling the Enterprise edition

Enterprise is the **same install** with more turned on — no migration, no reinstall.
The Community console already **lists every Enterprise feature (locked)** so your team
can see and preview what the upgrade adds before you buy.

### 1. See what's locked (Community)

In the console, open the **Enterprise** section in the left nav → **Editions & upgrade**
for a full Community-vs-Enterprise comparison. Each enterprise view (Compliance & GRC,
Multi-site fleet, Private AI copilot, …) shows a teaser with its value and a
**Preview this view** button that renders it with sample data — useful for demos.

From the CLI:

```bash
nervectl edition show      # current edition + which features are locked/open
```

### 2. Turn on Enterprise

Set the edition (either the config value or the environment variable), then restart or
reload:

```bash
# Option A — config
nervectl edition set Enterprise

# Option B — environment (e.g. in .env / compose / k8s)
NERVE_EDITION=Enterprise
# optional licence key (recorded for support; the edition is the gate)
NERVE_LICENSE_KEY=<your-key>
```

Docker: set `NERVE_EDITION=Enterprise` in `.env`, then `docker compose up -d`.
Kubernetes: add it to the `Secret`/env and roll the deployment.

### 3. Verify

```bash
nervectl edition show                     # edition: Enterprise · all features open
curl -s http://localhost:8000/api/editions  # is_enterprise: true
```

The locked teasers become live features immediately — `GET /api/grc`, `/api/fleet`,
`/api/copilot`, `/api/enterprise/{ti,siemxdr,pra,exposure}` now return real data, and
the 🔒 badges in the nav turn to ✓.

### 4. Scale out (multi-site)

For a multi-site estate, stand up the **central management plane** (HA) and point each
site's edge collector at it — see the [deployment topology](#architecture--editions)
and [`docs/DEPLOYMENT.md`](DEPLOYMENT.md). Each site can keep running its own node;
the plane aggregates and correlates across them.

> **Reverting** to Community is just `nervectl edition set Community` (or unset
> `NERVE_EDITION`). Nothing is removed — the enterprise views simply re-lock.

---

## 12. Everyday operations (nervectl)

`nervectl` is the engine's control CLI. Run `nervectl --help` for the full list.

> **Convention:** throughout this guide, `nervectl …` is shorthand. Run it as
> `docker compose exec cortex python nervectl …` (Docker, any OS incl. Windows PowerShell), or as
> `python nervectl …` from `backend/` with the local venv active. Avoid bare `./nervectl` — it only
> works from a Unix shell.

| Command | Purpose |
|---------|---------|
| `status` | Version, edition, license, loaded engines |
| `edition show` / `edition set <Community\|Enterprise>` | Show or switch the edition |
| `validate` | Schema-validate the unified config |
| `check` | End-to-end self-test |
| `onboard` | Readiness report + ATT&CK-ICS coverage |
| `rules [--engine X]` | List detection rules |
| `add-rule <file>` | Add a detection rule |
| `add-plugin <file>` | Register a plugin |
| `reload` | Hot-reload config without restart |
| `baseline-learn <logs> [--apply]` | Learn a behavioral baseline |
| `intel` | Threat-intel coverage summary |
| `segmentation` | Segmentation Assurance assessment |
| `export-compliance [--framework F] [--fmt md\|csv\|html\|json] [-o file]` | Export audit evidence |
| `user add\|passwd\|disable\|enable\|role\|list` | Manage GUI/API users |

---

## 13. Troubleshooting

**Port 8000 already in use**
Change `CORTEX_PORT` in `.env`, or the `ports:` mapping in `docker-compose.yml`.

**Build fails behind a TLS-inspection proxy** (`CERTIFICATE_VERIFY_FAILED` /
self-signed cert)
Either drop your proxy's CA at `backend/certs/corp-ca.crt`, **or** set build args
in `.env`:
```bash
PIP_TRUSTED_HOST=pypi.org files.pythonhosted.org
PIP_INDEX_URL=https://nexus.corp/repository/pypi/simple
```

**"NERVE_JWT_SECRET not set — using an ephemeral dev secret"**
Expected on a local trial (sessions reset on restart). Set `NERVE_JWT_SECRET`
for anything shared — see §9.

**`check` warns that auth is disabled**
Set `NERVE_AUTH_ENABLED=true` (and the `NERVE_KEY_*` values) — §9.

**Can't log in after changing users.yaml by hand**
Set passwords through the CLI (`nervectl user passwd <user>`) so they're hashed
correctly; the file never holds plaintext.

**Console loads but shows no data**
The first run uses sample telemetry; if you've switched to live sources, confirm
the sensor is registered (`nervectl onboard`) and sources are reaching the
collector (§8).

---

## 14. Where to go next

| Topic | Doc |
|-------|-----|
| Architecture overview | [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) |
| Enterprise edition | [`docs/ENTERPRISE.md`](ENTERPRISE.md) |
| Authentication & SSO | [`docs/AUTHENTICATION.md`](AUTHENTICATION.md) |
| Customer onboarding (deep) | [`docs/CUSTOMER_SETUP.md`](CUSTOMER_SETUP.md) |
| Production deployment | [`docs/DEPLOYMENT.md`](DEPLOYMENT.md) |
| Production readiness checklist | [`docs/PRODUCTION_READINESS.md`](PRODUCTION_READINESS.md) |
| API reference | [`docs/API_REFERENCE.md`](API_REFERENCE.md) |
| Telemetry schema | [`docs/TELEMETRY_SCHEMA.md`](TELEMETRY_SCHEMA.md) |
| Baselining | [`docs/BASELINING.md`](BASELINING.md) |
| Segmentation Assurance | [`docs/SEGMENTATION.md`](SEGMENTATION.md) |
| Storage & retention | [`docs/STORAGE.md`](STORAGE.md) |
| Streaming | [`docs/STREAMING.md`](STREAMING.md) |
| Passive sensor spec | [`docs/NERVE_PASSIVE_SENSOR_SPEC.md`](NERVE_PASSIVE_SENSOR_SPEC.md) |
| Contributing | [`../CONTRIBUTING.md`](../CONTRIBUTING.md) |
| Security policy | [`../SECURITY.md`](../SECURITY.md) |

---

<p align="center">
RAT Flea Cortex™ · Community Edition · Apache-2.0 · © 2026 Sudheer Kumar ·
<a href="https://nervesecu.co.in">RAT Flea Cyber</a>
</p>
