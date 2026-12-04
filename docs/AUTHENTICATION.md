# RAT Flea Cortex — Authentication & Web GUI Login

> Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).
> Platform v1.11.0+

RAT Flea Cortex ships an enterprise sign-in stack for the web GUI and API:

- **Local credentials** — PBKDF2-HMAC-SHA256 hashed passwords, signed **JWT** session tokens.
- **RBAC** — four least-privilege roles: `viewer < analyst < responder < admin`.
- **Enterprise SSO** — OpenID Connect (OIDC) authorization-code flow (Entra ID, Okta, Keycloak, …).
- **Brute-force protection** — per-account failed-attempt lockout; every sign-in is audited.
- **Demo access** — an optional one-click read-only session for customer walkthroughs.

The login page is served at **`/login`**; the console at **`/`** redirects there when auth is on and no
valid session is present. Service accounts (sensors, CI, integrations) keep using **API keys** — both an
API key and a session JWT are accepted as `Authorization: Bearer <token>`.

---

## 1. Production login in 6 steps

```bash
# 1) From the repo, prepare the environment file
cd deploy
cp ../.env.example .env

# 2) Set the TLS hostname and the required secrets (never commit real values)
#    NERVE_DOMAIN=soc.customer.example
#    NERVE_JWT_SECRET=$(openssl rand -hex 32)      # REQUIRED — signs session tokens
#    NERVE_AUTH_ENABLED=true                        # already set in the prod compose
#    NERVE_KEY_ADMIN=$(openssl rand -hex 24)        # service-account API keys
editor .env

# 3) Bring up the stack (API + console + PostgreSQL + Caddy TLS)
docker compose -f docker-compose.prod.yml up -d

# 4) Change the seeded demo passwords (do this before exposing the server)
docker compose -f docker-compose.prod.yml exec cortex ./nervectl user passwd admin
docker compose -f docker-compose.prod.yml exec cortex ./nervectl user passwd analyst

# 5) (optional) add your real operators
docker compose -f docker-compose.prod.yml exec cortex ./nervectl user add j.doe --role responder

# 6) Open the GUI and sign in
#    https://soc.customer.example/login
```

Caddy provisions the TLS certificate automatically for `NERVE_DOMAIN` (or an internal CA when air-gapped).
After sign-in the browser holds a short-lived JWT and sends it as `Authorization: Bearer <jwt>` on every
API call; the SSE live stream carries it as `?access_token=` (EventSource cannot set headers).

---

## 2. Managing users (`nervectl user`)

Users live in `config/engine/users.yaml` as **PBKDF2 hashes** — never plaintext. Manage them with the CLI
(passwords are read interactively; never pass them on the command line in production):

```bash
./nervectl user list                      # show users, roles, status
./nervectl user add alice --role analyst  # prompts for a password (min 10 chars)
./nervectl user passwd alice              # rotate a password
./nervectl user role alice --role admin   # change role
./nervectl user disable alice             # revoke access (keeps the record)
./nervectl user hash                       # print a hash to paste into yaml or NERVE_USERS
```

Alternatively, inject users without touching the file via the `NERVE_USERS` env var
(`"user:role:<pbkdf2-hash>;..."`).

**Seeded demo credentials (change before production):**

| Username | Password | Role |
|---|---|---|
| `admin` | `Nerve@Admin#2026` | admin |
| `analyst` | `Nerve@Analyst#2026` | analyst |
| `responder` | `Nerve@Responder#2026` | responder |
| `viewer` | `Nerve@Viewer#2026` | viewer |

---

## 3. Enterprise SSO (OpenID Connect)

Turn on SSO by setting the OIDC env vars (or `security.auth.oidc` in `config/nerve.config.yaml`). It is
completely inert until enabled, so air-gapped deployments are unaffected.

```bash
NERVE_OIDC_ENABLED=true
NERVE_OIDC_ISSUER=https://login.microsoftonline.com/<tenant>/v2.0   # Entra ID example
NERVE_OIDC_CLIENT_ID=<app-client-id>
NERVE_OIDC_CLIENT_SECRET=<app-client-secret>
NERVE_OIDC_REDIRECT_URI=https://soc.customer.example/api/auth/oidc/callback
```

Map IdP groups to RAT Flea Cortex roles in config:

```yaml
security:
  auth:
    oidc:
      role_claim: groups
      role_map:
        "<entra-group-guid-admins>":   admin
        "<entra-group-guid-analysts>": analyst
      default_role: viewer
```

Flow: the login page shows **Single Sign-On** → `/api/auth/oidc/login` redirects to the IdP → the IdP
returns to `/api/auth/oidc/callback` → RAT Flea Cortex verifies the code, maps the role, mints a session JWT, and
hands it to the GUI. A `state` cookie protects against CSRF.

---

## 4. Auth API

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
# programmatic login
TOKEN=$(curl -s -X POST https://soc.customer.example/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"analyst","password":"…"}' | jq -r .token)
curl -s https://soc.customer.example/api/overview -H "Authorization: Bearer $TOKEN"
```

---

## 5. Roles (RBAC)

| Role | Capabilities |
|---|---|
| `viewer` | read |
| `analyst` | read · ask · hunt |
| `responder` | read · ask · hunt · ingest · scenario · respond (tier 0–1) |
| `admin` | all of the above · engine update · engine reload · user & feed management |

RBAC is enforced server-side on every mutating route via the `require_role` dependency, independent of the
GUI. The JWT carries the role; tampering is prevented by the HS256 signature over `NERVE_JWT_SECRET`.

---

## 6. Security notes

- **Set `NERVE_JWT_SECRET`** (≥32 bytes) in production — without it the server uses an ephemeral per-process
  secret and sessions reset on restart. The prod compose makes it required.
- Tokens are **short-lived** (`NERVE_JWT_TTL`, default 8h); logout is client-side discard. For immediate
  global revocation, rotate `NERVE_JWT_SECRET` (invalidates all sessions).
- Login is **rate-limited** (per-IP) and **lockout-protected** (per-account): 5 failures → 15-minute lock.
- All sign-ins (success, failure, SSO, demo) are written to the **tamper-evident audit trail**
  (`GET /api/store/audit`).
- Passwords are **never stored or logged in plaintext**; `users.yaml` holds only PBKDF2 hashes.
- The **demo** session is read-only (`viewer`) and is off by default in production.
