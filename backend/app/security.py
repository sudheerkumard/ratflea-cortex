# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Production security layer: API-key / bearer authentication, role-based access
control (RBAC), configurable CORS, security headers and request IDs.

Driven by the unified config (`security:` block in nerve.config.yaml) and
environment overrides, so one config controls the whole platform's posture:

    security:
      auth:
        enabled: true
        keys:
          - { key_env: NERVE_KEY_SOC,   role: analyst }
          - { key_env: NERVE_KEY_ADMIN, role: admin }
      cors:
        allow_origins: ["https://soc.customer.example"]

Auth is DISABLED by default so the local demo/PoC runs open; enable it (config
or NERVE_AUTH_ENABLED=true) for any shared or customer deployment. In a hardened
deployment auth is typically also enforced at the ingress/API gateway (mTLS or
SSO); this layer is the in-app backstop and the source of role for RBAC.
"""
from __future__ import annotations
import logging
import os
import time
import uuid
from collections import defaultdict

from fastapi import Header, HTTPException, Request
from fastapi.responses import JSONResponse

from . import nerve_config
from . import ops

log = logging.getLogger("nerve.security")

# fixed-window per-client rate limiter (in-process; front with a gateway at scale)
_RL_HITS: dict = defaultdict(list)


def rate_limit_per_min() -> int:
    env = os.environ.get("NERVE_RATE_LIMIT_PER_MIN")
    if env is not None:
        try:
            return int(env)
        except ValueError:
            return 0
    rl = (_cfg().get("rate_limit", {}) or {})
    return int(rl.get("per_min", 0)) if rl.get("enabled") else 0


def _rate_ok(client: str) -> bool:
    limit = rate_limit_per_min()
    if limit <= 0:
        return True
    now = time.time()
    window = _RL_HITS[client]
    window[:] = [t for t in window if now - t < 60]
    if len(window) >= limit:
        return False
    window.append(now)
    return True

ROLE_RANK = {"viewer": 1, "analyst": 2, "responder": 3, "admin": 4}
# endpoints reachable without a key even when auth is on (branding + liveness + docs)
_OPEN = {"/api/health", "/api/ready", "/api/version", "/metrics",
         "/api/docs", "/api/openapi.json", "/api/redoc", "/api/config",
         # login flow must be reachable without a session
         "/api/auth/login", "/api/auth/providers", "/api/auth/demo",
         "/api/auth/oidc/login", "/api/auth/oidc/callback"}


def _cfg() -> dict:
    return getattr(nerve_config, "SECURITY", {}) or {}


def auth_enabled() -> bool:
    env = os.environ.get("NERVE_AUTH_ENABLED")
    if env is not None:
        return env.strip().lower() in ("1", "true", "yes", "on")
    return bool((_cfg().get("auth", {}) or {}).get("enabled", False))


def _split_tenants(spec) -> list:
    """Parse a tenant grant. '*' / '' / None -> ['*'] (all); else a '|'-separated list."""
    if spec is None:
        return ["*"]
    if isinstance(spec, (list, tuple)):
        vals = [str(s).strip() for s in spec if str(s).strip()]
    else:
        vals = [s.strip() for s in str(spec).replace(",", "|").split("|") if s.strip()]
    return vals or ["*"]


def _keys() -> dict:
    """Return {api_key: {"role", "tenants"}}. Keys come from env (never hard-coded in config).

    Compact env form supports an optional tenant grant as a third field:
        NERVE_API_KEYS="k1:analyst:Riverside|Lakeside,k2:admin:*,k3:viewer"
    A key with no tenant field is granted all tenants ('*'), preserving single-tenant deploys.
    """
    out = {}
    # 1) compact env form:  key:role[:tenant|tenant|...]
    for pair in os.environ.get("NERVE_API_KEYS", "").split(","):
        parts = pair.split(":")
        if len(parts) >= 2 and parts[0].strip():
            out[parts[0].strip()] = {"role": (parts[1].strip() or "viewer"),
                                     "tenants": _split_tenants(parts[2] if len(parts) > 2 else None)}
    # 2) config form: each entry names an env var that holds the secret
    for item in (_cfg().get("auth", {}) or {}).get("keys", []):
        key = os.environ.get(item["key_env"]) if item.get("key_env") else item.get("key")
        if key:
            tspec = item.get("tenants")
            if item.get("tenants_env"):
                tspec = os.environ.get(item["tenants_env"])
            out[key] = {"role": item.get("role", "viewer"), "tenants": _split_tenants(tspec)}
    return out


def principal(authorization: str | None, x_api_key: str | None) -> dict | None:
    token = None
    if x_api_key:
        token = x_api_key.strip()
    elif authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    if not token:
        return None
    rec = _keys().get(token)
    if rec:
        return {"role": rec["role"], "tenants": rec.get("tenants", ["*"]),
                "token_suffix": token[-4:], "via": "api_key"}
    # session JWT issued by the login flow (Authorization: Bearer <jwt>)
    if token.count(".") == 2:
        from . import auth
        p = auth.decode_token(token)
        if p:
            p.setdefault("tenants", ["*"])     # JWTs may carry a 'tenants' claim; default all
            return p
    return None


def allowed_tenants(p: dict | None) -> list:
    """The tenant grant for a principal. ['*'] (or auth disabled) => all tenants."""
    if not auth_enabled() or not p:
        return ["*"]
    return p.get("tenants", ["*"]) or ["*"]


def tenant_authorized(p: dict | None, tenant: str) -> bool:
    allow = allowed_tenants(p)
    return "*" in allow or (tenant or "").lower() in {a.lower() for a in allow}


def _is_open(path: str) -> bool:
    return path in _OPEN or path.startswith("/app") or path == "/" or not path.startswith("/api")


def _sec_headers(request_id: str) -> dict:
    return {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Opener-Policy": "same-origin",
        "X-Request-ID": request_id,
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    }


def require_role(min_role: str = "viewer"):
    """FastAPI dependency: enforce a minimum role on a route (for mutations)."""
    async def _dep(request: Request,
                   authorization: str = Header(None),
                   x_api_key: str = Header(None, alias="X-API-Key")):
        if not auth_enabled():
            return {"role": "admin", "anonymous": True}
        p = getattr(request.state, "principal", None) or principal(authorization, x_api_key)
        if not p:
            raise HTTPException(401, "missing or invalid API key")
        if ROLE_RANK.get(p["role"], 0) < ROLE_RANK.get(min_role, 1):
            raise HTTPException(403, f"role '{p['role']}' cannot perform a '{min_role}' action")
        return p
    return _dep


def cors_origins() -> list:
    cfg = (_cfg().get("cors", {}) or {}).get("allow_origins")
    env = os.environ.get("NERVE_CORS_ORIGINS")
    if env:
        return [o.strip() for o in env.split(",") if o.strip()]
    if cfg:
        return cfg
    if auth_enabled():
        log.warning("CORS allow_origins not set while auth is enabled; defaulting to none.")
        return []
    return ["*"]  # demo/PoC default


def install(app) -> None:
    """Attach the auth + security-headers + request-id middleware to the app."""
    @app.middleware("http")
    async def _mw(request: Request, call_next):  # noqa: ANN001
        rid = request.headers.get("x-request-id") or uuid.uuid4().hex[:16]
        path = request.url.path
        # rate limiting (per client IP) on API paths
        if path.startswith("/api") and not _is_open(path):
            client = (request.client.host if request.client else "unknown")
            if not _rate_ok(client):
                ops.record_request(429)
                return JSONResponse({"detail": "rate limit exceeded", "request_id": rid},
                                    status_code=429, headers=_sec_headers(rid))
        if auth_enabled() and not _is_open(path):
            # EventSource (SSE) can't set headers, so accept a session token as ?access_token= too
            authz = request.headers.get("authorization")
            if not authz and request.query_params.get("access_token"):
                authz = "Bearer " + request.query_params["access_token"]
            p = principal(authz, request.headers.get("x-api-key"))
            if not p:
                ops.record_request(401)
                return JSONResponse({"detail": "missing or invalid API key", "request_id": rid},
                                    status_code=401, headers=_sec_headers(rid))
            request.state.principal = p
        resp = await call_next(request)
        for k, v in _sec_headers(rid).items():
            resp.headers.setdefault(k, v)
        ops.record_request(resp.status_code)
        return resp

    log.info("RAT Flea Cortex security installed (auth_enabled=%s, rate_limit/min=%s)",
             auth_enabled(), rate_limit_per_min())
