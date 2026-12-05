#!/usr/bin/env bash
# ============================================================================
#  RAT Flea Cortex - one-command launcher for macOS / Linux
#  Apache-2.0. Copyright 2026 Sudheer Kumar.
#
#    ./scripts/start.sh            Build & start with LOGIN REQUIRED (JWT secret auto-generated).
#    ./scripts/start.sh --demo     Showcase demo: Enterprise views + demo data (for showing customers).
#    ./scripts/start.sh --sso       Also start bundled Keycloak SSO.
#    ./scripts/start.sh --stop      Stop the stack.
#    ./scripts/start.sh --reset     Stop and delete all data/volumes.
#    ./scripts/start.sh --build     Force a no-cache rebuild.
# ============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
ENV_FILE="$ROOT/.env"
URL="http://localhost:8000"

DEMO=0; SSO=0; STOP=0; RESET=0; BUILD=0
for a in "$@"; do case "$a" in
  --demo) DEMO=1;; --sso) SSO=1;; --stop) STOP=1;; --reset) RESET=1;; --build) BUILD=1;;
  *) echo "unknown option: $a" >&2; exit 2;; esac; done

ok(){ printf '  \033[32m[ok]\033[0m   %s\n' "$1"; }
note(){ printf '  \033[33m[note]\033[0m %s\n' "$1"; }
step(){ printf '\n\033[36m== %s\033[0m\n' "$1"; }

COMPOSE=(docker compose -f docker-compose.yml)
[ "$SSO" = 1 ] && COMPOSE+=(-f deploy/sso/docker-compose.sso.yml)

command -v docker >/dev/null || { echo "Docker is not installed or not on PATH." >&2; exit 1; }

if [ "$STOP" = 1 ] || [ "$RESET" = 1 ]; then
  step "$([ "$RESET" = 1 ] && echo 'Stopping and DELETING all data' || echo 'Stopping')"
  [ "$RESET" = 1 ] && "${COMPOSE[@]}" down -v || "${COMPOSE[@]}" down
  ok "stopped"; exit 0
fi

gen_secret(){ openssl rand -base64 48 2>/dev/null || head -c 48 /dev/urandom | base64; }

set_env(){ # set_env KEY VALUE  -> create .env from template if needed, then set/add the line
  local key="$1" val="$2"
  [ -f "$ENV_FILE" ] || { [ -f "$ROOT/.env.example" ] && cp "$ROOT/.env.example" "$ENV_FILE" || : > "$ENV_FILE"; }
  if grep -q "^${key}=" "$ENV_FILE"; then
    sed -i.bak "s|^${key}=.*|${key}=${val}|" "$ENV_FILE" && rm -f "$ENV_FILE.bak"
  else
    printf '%s=%s\n' "$key" "$val" >> "$ENV_FILE"
  fi
}

if [ "$DEMO" = 1 ]; then
  step "Showcase demo (Enterprise views + demo data)"
  set_env NERVE_AUTH_ENABLED true        # login on -> no 'DEMO MODE' banner
  set_env NERVE_EDITION      Enterprise  # unlock the Enterprise views for the walkthrough
  set_env NERVE_SEED_DEMO    true         # load the Riverside Water & Power showcase data
  note "demo data + Enterprise views on; sign in with admin / Nerve@Admin#2026"
else
  if [ ! -f "$ENV_FILE" ]; then
    step "First run - creating .env with login enabled"
    cp "$ROOT/.env.example" "$ENV_FILE"
    SECRET="$(gen_secret)"
    sed -i.bak "s|^NERVE_AUTH_ENABLED=.*|NERVE_AUTH_ENABLED=true|; s|^NERVE_JWT_SECRET=.*|NERVE_JWT_SECRET=${SECRET}|" "$ENV_FILE" && rm -f "$ENV_FILE.bak"
    ok "generated a JWT secret and enabled login"
  else
    sed -i.bak 's/^NERVE_AUTH_ENABLED=.*/NERVE_AUTH_ENABLED=true/' "$ENV_FILE" && rm -f "$ENV_FILE.bak"
    ok "login enabled (.env already present)"
  fi
fi

step "Building and starting"
if [ "$BUILD" = 1 ]; then "${COMPOSE[@]}" build --no-cache; "${COMPOSE[@]}" up -d
else "${COMPOSE[@]}" up -d --build; fi

step "Ready"
ok "Console:  $URL"
if [ "$SSO" = 1 ]; then
  ok "Keycloak: http://localhost:8080  (admin: kcadmin / kcadmin)"
  echo "  SSO users: sso-admin / Sso@Admin#2026  ·  sso-analyst / Sso@Analyst#2026"
elif [ "$DEMO" = 1 ]; then
  echo "  Showcase demo: sign in  admin / Nerve@Admin#2026  — Riverside Water & Power data is loaded."
else
  echo "  Sign in: admin / Nerve@Admin#2026   (rotate: docker compose exec cortex python nervectl user passwd admin)"
fi
