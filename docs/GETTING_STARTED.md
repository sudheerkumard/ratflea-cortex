<!--
  RAT Flea Cortex — First-Time Setup
  Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).
-->

# Install RAT Flea Cortex — First-Time Setup

This is the standard way to install and run RAT Flea Cortex on your own machine or server.
Follow the five steps in order. It takes about **10 minutes** (most of that is the first build).

> **You only need to do one thing per step.** Pick the command block for your operating system and run it.
> When you finish Step 4 you have a secured, logged-in product running at `http://localhost:8000`.

---

## Before you begin

You need **one** thing installed: **Docker**.

| Your system | Install |
|---|---|
| **Windows** | [Docker Desktop](https://www.docker.com/products/docker-desktop/) — install, then launch it so it's running |
| **macOS** | [Docker Desktop](https://www.docker.com/products/docker-desktop/) — install, then launch it |
| **Linux** | [Docker Engine + Compose plugin](https://docs.docker.com/engine/install/) |

Check it's ready (any OS):
```
docker version
```
If that prints a version, you're good. (On Windows, run all commands in **PowerShell**.)

---

## Step 1 — Download the product

```
git clone https://github.com/sudheerkumard/ratflea-cortex.git
cd ratflea-cortex
```
No Git? Download the ZIP from the GitHub page, unzip it, and open a terminal in that folder.

---

## Step 2 — Start it (one command)

This builds the product, turns **login on**, and starts it. The first run takes a few minutes.

**Windows (PowerShell):**
```
powershell -ExecutionPolicy Bypass -File scripts\windows\start.ps1
```

**macOS / Linux:**
```
./scripts/start.sh
```

Wait until it says **Ready** and shows `Console: http://localhost:8000`.

---

## Step 3 — Open it and sign in

Open **http://localhost:8000** in your browser. You'll see the sign-in page.

Sign in with the built-in administrator account:

| Username | Password |
|---|---|
| `admin` | `Nerve@Admin#2026` |

That's it — you're in the product.

---

## Step 4 — Change the admin password (important)

The built-in password is public, so change it before anyone else can reach this server:

```
docker compose exec cortex python nervectl user passwd admin
```
It will ask you to type a new password twice. Done.

> This same command manages all users — see **[Add your team](#add-your-team)** below.

---

## Step 5 — You're running. What now?

You now have a live product. From the console you can:

- **Command center** — current risk, critical incidents, site posture.
- **Live alerts / Incidents** — detections from the built-in engines.
- **Connect your data** — switch from the demo to your own telemetry. The product is **agentless**
  (passive network sensor + forwarding from your existing syslog/SIEM/OT sensors). Full walkthrough —
  start fresh, then feed real data: **[docs/CONNECT_TELEMETRY.md](CONNECT_TELEMETRY.md)**.

Until you connect real sources, the console shows a sample scenario so you can explore the features. To
start with an **empty** console instead, set `NERVE_SEED_DEMO=false` (see the guide above).

---

# Running it day to day

All commands run from the `ratflea-cortex` folder.

| What you want | Command |
|---|---|
| Start (after first setup) | Windows: `scripts\windows\start.ps1`  ·  macOS/Linux: `./scripts/start.sh` |
| Stop | `docker compose down` |
| See logs | `docker compose logs -f cortex` |
| Update to the latest version | `git pull` then run the Step 2 command again |
| Check health / version | `docker compose exec cortex python nervectl status` |

Your settings and users live in the `config/` folder on your machine, so they **survive restarts and updates**.

---

## Add your team

Manage login accounts with `nervectl` (it runs inside the product's container, so the same command works
on every OS):

```
docker compose exec cortex python nervectl user list
docker compose exec cortex python nervectl user add jsmith --role analyst --name "J. Smith"
docker compose exec cortex python nervectl user passwd jsmith
docker compose exec cortex python nervectl user disable analyst
```

The four roles, least-privilege: **`viewer`** (read) · **`analyst`** (read + hunt) ·
**`responder`** (+ respond) · **`admin`** (full control). Passwords are stored only as secure hashes.

---

## If something goes wrong

| What you see | What it means | What to do |
|---|---|---|
| `docker version` fails | Docker isn't running | Start Docker Desktop (Windows/macOS), then retry |
| The browser can't open `localhost:8000` | Still building, or not started | Wait for "Ready", or check `docker compose logs -f cortex` |
| `The token '&&' is not a valid statement separator` | You used `&&` in PowerShell | Run each command on its own line |
| `./nervectl ... is not recognized` | That's a Linux-only shortcut | Use `docker compose exec cortex python nervectl ...` instead |
| `service "cortex" is not running` | The product isn't started yet | Run the Step 2 command first |
| Console opens with no login + a “DEMO MODE” banner | You're in demo mode (started with `-Demo`/`--demo`, or an old `.env` has `NERVE_AUTH_ENABLED=false`) | Delete `.env` (or set it to `true`), then `docker compose down` and run Step 2 again |
| Container keeps restarting | Old build cached | `docker compose build --no-cache cortex` then run Step 2 again |
| Signed in but everything is read-only | You're on a `viewer`/demo account | Sign in as `admin` |

Still stuck? Open an issue: https://github.com/sudheerkumard/ratflea-cortex/issues

---

# Going further (optional)

These are **not** needed for a standard install — reach for them when you need them:

| Goal | Where |
|---|---|
| Single sign-on (Keycloak, Entra ID, Okta) | **[docs/AUTHENTICATION.md](AUTHENTICATION.md)** |
| Production deployment with HTTPS (TLS), PostgreSQL, Kubernetes | **[deploy/README.md](../deploy/README.md)** |
| What the product is & how it's built | **[docs/ARCHITECTURE.md](ARCHITECTURE.md)** · **[docs/PRODUCT_OVERVIEW.md](PRODUCT_OVERVIEW.md)** |
| Community vs Enterprise, and turning on Enterprise | **[docs/ENTERPRISE.md](ENTERPRISE.md)** |
| Run a quick no-login demo instead of a real install | Step 2 command with `-Demo` (Windows) / `--demo` (macOS/Linux) |
| Full `nervectl` command reference | `docker compose exec cortex python nervectl --help` |

---

*RAT Flea Cortex · Product designed and developed by Sudheer Kumar · Apache-2.0 ·
[RAT Flea Cyber](https://nervesecu.co.in)*
