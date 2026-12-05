# RAT Flea Cortex — Authentication & Login

> Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).
> Platform v2.1.0+

RAT Flea Cortex ships a complete sign-in stack for the web console and API:

- **Local credentials** — PBKDF2-HMAC-SHA256 hashed passwords, signed **JWT** sessions.
- **RBAC** — four least-privilege roles: `viewer < analyst < responder < admin`.
- **Enterprise SSO** — OpenID Connect (Entra ID, Okta, **Keycloak**, …), with a bundled Keycloak you can run in one command.
- **Brute-force protection** — per-account lockout; every sign-in is audited.
- **Demo access** — optional one-click read-only session for walkthroughs.

The console is at **`/`** and the login page at **`/login`**. When login is **on** (the default for
Docker runs), the console redirects to `/login` until you have a valid session. When login is **off**
(demo mode), the console opens directly and shows a **“DEMO MODE — authentication is disabled”** banner
so an unsecured instance is never mistaken for a secured one.

---

## 0. Login is on by default (Docker)

The shipped `docker-compose.yml` sets `NERVE_AUTH_ENABLED=true`, so **`docker compose up` and the
launchers require login out of the box** — the login page appears and the four seeded credentials work
(nothing to create first). A unique signing secret is auto-generated on first run, so sessions survive
restarts with no configuration.

You only land in the open demo console if you **opt in** to demo mode (launcher `-Demo`/`--demo`, or
`NERVE_AUTH_ENABLED=false`). If you expected login but got the demo console with the amber banner, you're
in demo mode — remove that setting and recreate: `docker compose down` then `docker compose up -d`. Raw
local-dev runs (`uvicorn app.main:app` with no env) stay open by design; set `NERVE_AUTH_ENABLED=true`
there to require login.

---

## 1. Starting it (login is already on)

The launcher starts the stack with login on and a persistent secret — on any OS.

**Windows (PowerShell, Docker Desktop):**
```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows\start.ps1
```
**macOS / Linux:**
```bash
./scripts/start.sh
```

Then open **http://localhost:8000** → you get the login page. Sign in with `admin / Nerve@Admin#2026`.

Other launcher options (same on both, `-Demo`/`--demo` etc.):

| Windows | macOS/Linux | Effect |
|---|---|---|
| `start.ps1` | `start.sh` | Login required (default) |
| `start.ps1 -Demo` | `start.sh --demo` | Open demo console, no login (DEMO banner) |
| `start.ps1 -Sso` | `start.sh --sso` | Login + bundled **Keycloak SSO** |
| `start.ps1 -Stop` | `start.sh --stop` | Stop the stack |
| `start.ps1 -Reset` | `start.sh --reset` | Stop and delete all data |

---

## 2. Turn on login — the manual way (.env)

`docker compose` auto-loads a `.env` file next to `docker-compose.yml`. Copy the template and edit it:

```powershell
Copy-Item .env.example .env        # Windows PowerShell
```
```bash
cp .env.example .env               # macOS / Linux
```

Set at least these in `.env`:
```ini
NERVE_AUTH_ENABLED=true
NERVE_JWT_SECRET=<a long random string>   # openssl rand -base64 48
```
Then rebuild and start:
```bash
docker compose up -d --build
```

> **PowerShell note:** PowerShell does not accept `&&` as a command separator. Run commands on
> separate lines, or use `;`. Do **not** use Linux paths like `. .venv/bin/activate` on Windows.

---

## 3. Seeded credentials (change before production)

| Username | Password | Role |
|---|---|---|
| `admin` | `Nerve@Admin#2026` | admin |
| `analyst` | `Nerve@Analyst#2026` | analyst |
| `responder` | `Nerve@Responder#2026` | responder |
| `viewer` | `Nerve@Viewer#2026` | viewer |

These are **public knowledge** (they live in `config/engine/users.yaml`). Treat any instance still using
them as unauthenticated — rotate them before exposing the server (section 4).

---

## 4. Managing users (`nervectl`) — cross-platform

`nervectl` is a Python tool that runs **inside the container** (it uses the backend’s modules). Use these
forms — they work identically on Windows PowerShell, macOS, and Linux. **Do not** use `./nervectl`
(that is a bare shell script and only works from inside a Unix shell with the backend installed).

**While the stack is running:**
```bash
docker compose exec cortex python nervectl user list
docker compose exec cortex python nervectl user passwd admin          # prompts for the new password
docker compose exec cortex python nervectl user add alice --role responder --name "Alice Ng"
docker compose exec cortex python nervectl user role analyst --role admin
docker compose exec cortex python nervectl user disable analyst
```

**If the container is NOT running** (e.g. you see `service "cortex" is not running`), use `run --rm`,
which starts a throwaway container just for the command:
```bash
docker compose run --rm cortex python nervectl user passwd admin
```

**Non-interactive** (CI/automation — note it can leak via shell history):
```bash
docker compose exec cortex python nervectl user passwd admin --password "NewStrongPass#2026"
```

Changes are written to `config/engine/users.yaml`, which is volume-mounted, so they **persist on the host**.
Passwords are stored only as PBKDF2 hashes — never plaintext.

---

## 5. Enterprise SSO (OpenID Connect)

### 5a. Bundled Keycloak — one command

The repo ships an optional Keycloak with a pre-built `ratflea-cortex` realm (client `cortex-console`,
four roles, demo SSO users), wired to Cortex’s OIDC.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows\start.ps1 -Sso    # Windows
```
```bash
./scripts/start.sh --sso                                                    # macOS/Linux
```
…or by hand:
```bash
docker compose -f docker-compose.yml -f deploy/sso/docker-compose.sso.yml up -d --build
```

Open **http://localhost:8000**, click **“Single Sign-On”**, and use an SSO user:

| Username | Password | Cortex role |
|---|---|---|
| `sso-admin` | `Sso@Admin#2026` | admin |
| `sso-analyst` | `Sso@Analyst#2026` | analyst |
| `sso-responder` | `Sso@Responder#2026` | responder |
| `sso-viewer` | `Sso@Viewer#2026` | viewer |

Keycloak admin console: **http://localhost:8080** (`kcadmin` / `kcadmin`). The realm and client secret
(`cortex-sso-demo-secret-change-me`) are **demo values — change them for anything real**: edit
`deploy/sso/realms/ratflea-cortex-realm.json` and the matching `CORTEX_OIDC_CLIENT_SECRET`.

> **How the hostname works:** `*.localtest.me` resolves to `127.0.0.1`, and the compose network aliases
> Keycloak to the same name, so the browser and the Cortex container reach one consistent issuer
> (`http://keycloak.localtest.me:8080`). That avoids the usual Docker + OIDC “issuer mismatch” for local use.

### 5b. Your own IdP (Entra ID, Okta, Keycloak)

Point Cortex at an existing IdP via env (in `.env`):
```ini
NERVE_OIDC_ENABLED=true
NERVE_OIDC_ISSUER=https://login.microsoftonline.com/<tenant>/v2.0
NERVE_OIDC_CLIENT_ID=<app-client-id>
NERVE_OIDC_CLIENT_SECRET=<app-client-secret>
NERVE_OIDC_REDIRECT_URI=https://soc.example.com/api/auth/oidc/callback
```
Map IdP groups to Cortex roles in `config/nerve.config.yaml` under `security.auth.oidc`:
```yaml
role_claim: groups
role_map:
  "<your-admins-group-id>":   admin
  "<your-analysts-group-id>": analyst
default_role: viewer
```
SSO is completely inert until `NERVE_OIDC_ENABLED=true`, so air-gapped deployments are unaffected.

---

## 6. Auth API

| Method | Path | Description |
|---|---|---|
| GET  | `/api/auth/providers` | What the login page offers (local, SSO, demo) |
| POST | `/api/auth/login` | `{"username","password"}` → signed JWT session |
| GET  | `/api/auth/me` | Current session identity + permissions |
| POST | `/api/auth/logout` | Client discards the token (stateless) |
| POST | `/api/auth/demo` | One-click read-only demo session (if enabled) |
| GET  | `/api/auth/oidc/login` | Begin the SSO authorization-code flow |
| GET  | `/api/auth/oidc/callback` | SSO callback → mints a session |

```bash
TOKEN=$(curl -s -X POST http://localhost:8000/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"analyst","password":"Nerve@Analyst#2026"}' | jq -r .token)
curl -s http://localhost:8000/api/overview -H "Authorization: Bearer $TOKEN"
```

---

## 7. Roles (RBAC)

| Role | Capabilities |
|---|---|
| `viewer` | read |
| `analyst` | read · ask · hunt |
| `responder` | read · ask · hunt · ingest · scenario · respond (tier 0–1) |
| `admin` | all of the above · engine update · engine reload · user & feed management |

RBAC is enforced server-side on every mutating route, independent of the GUI. The JWT carries the role;
tampering is prevented by the HS256 signature over `NERVE_JWT_SECRET`.

---

## 8. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Console opens with **no login**; amber “DEMO MODE” banner | Auth is off (default) | Enable login (section 1 or 2) |
| `service "cortex" is not running` on `docker compose exec` | Container down / crash-looping | Start it: `docker compose up -d --build`; for a one-off command use `docker compose run --rm cortex python nervectl …` |
| `The token '&&' is not a valid statement separator` | You used `&&` in PowerShell | Put each command on its own line, or use `;` |
| `./nervectl : ... is not recognized` | `./nervectl` only runs inside a Unix shell | Use `docker compose exec cortex python nervectl …` |
| Container keeps restarting, logs show `ModuleNotFoundError` | Stale image (old deps) | Rebuild without cache: `docker compose build --no-cache cortex` then `docker compose up -d` |
| Signed in but everything is read-only | Logged in as `viewer`/demo | Sign in as `admin`, or set the user’s role with `nervectl user role` |
| SSO button missing | OIDC not enabled | Use `-Sso`/`--sso`, or set `NERVE_OIDC_ENABLED=true` |

---

## 9. Security notes

- **Always set `NERVE_JWT_SECRET`** (≥32 bytes) for a real deployment — without it the server uses an
  ephemeral per-process secret and sessions reset on restart. The launchers generate one for you.
- Tokens are **short-lived** (8h default). For immediate global revocation, rotate `NERVE_JWT_SECRET`
  (invalidates all sessions).
- Login is **rate-limited** (per-IP) and **lockout-protected** (per-account): 5 failures → 15-minute lock.
- All sign-ins (success, failure, SSO, demo) are written to the **tamper-evident audit trail**
  (`GET /api/store/audit`).
- Rotate the seeded demo passwords **and** the bundled Keycloak realm/secret before exposing anything.
- Put the console behind TLS (a reverse proxy such as Caddy/Nginx/your ingress) for any non-local use;
  set `security.cors.allow_origins` to your real origin when auth is on.

### Production TLS stack (one step up from local)

For a hardened, internet-facing deployment, use the production compose — Caddy (automatic HTTPS) in front
of a non-root, read-only Cortex container, with PostgreSQL for durable storage and **auth enforced**:

```bash
cd deploy
cp ../.env.example .env     # set NERVE_DOMAIN, NERVE_JWT_SECRET, DB_PASSWORD, NERVE_KEY_*
docker compose -f docker-compose.prod.yml up -d
# sign in at  https://<NERVE_DOMAIN>/login
```

In production, point SSO at your **own** IdP (Entra/Okta/corporate Keycloak) via `NERVE_OIDC_*` — the
bundled Keycloak in `deploy/sso` is for local demos only. See [`deploy/README.md`](../deploy/README.md)
for Kubernetes and air-gapped models.
