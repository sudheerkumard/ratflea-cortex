# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Enterprise authentication for the RAT Flea Cortex web GUI and API:

  * Local credentials — PBKDF2-HMAC-SHA256 password hashing (stdlib; no external
    crypto dependency), a config/env user store, and signed JWT session tokens.
  * RBAC — four roles (viewer < analyst < responder < admin), shared with security.py.
  * Brute-force protection — per-identity failed-attempt lockout.
  * SSO / OIDC (optional) — OpenID Connect authorization-code flow, config-driven and
    air-gap-safe (entirely inert unless explicitly enabled); maps an IdP claim to a role.
  * Demo access — an optional one-click viewer session for customer walkthroughs.

Tokens are stateless JWTs (HS256) signed with NERVE_JWT_SECRET (or security.auth.jwt_secret).
The GUI stores the token and sends it as `Authorization: Bearer <jwt>`; security.principal()
accepts it exactly like an API key, so every existing RBAC check keeps working.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from datetime import datetime, timezone

import jwt  # PyJWT

from . import nerve_config

log = logging.getLogger("nerve.auth")

ROLE_RANK = {"viewer": 1, "analyst": 2, "responder": 3, "admin": 4}
_PBKDF2_ITERS = 600_000
_ISS = "nerve-cortex"
_FAILS: dict = {}            # identity -> [timestamps] of recent failed logins
_DEV_SECRET: str | None = None


# --------------------------------------------------------------------------- config
def _auth_cfg() -> dict:
    return (getattr(nerve_config, "SECURITY", {}) or {}).get("auth", {}) or {}


def token_ttl_seconds() -> int:
    try:
        return int(os.environ.get("NERVE_JWT_TTL", _auth_cfg().get("token_ttl_seconds", 28800)))
    except ValueError:
        return 28800


def jwt_secret() -> str:
    """Signing secret: env first, then config. If neither is set, generate a unique
    secret and persist it under the config dir so sessions survive restarts (zero-config
    login). Falls back to an ephemeral per-process secret only if that path isn't
    writable (e.g. a read-only production FS — set NERVE_JWT_SECRET explicitly there)."""
    global _DEV_SECRET
    sec = os.environ.get("NERVE_JWT_SECRET") or _auth_cfg().get("jwt_secret")
    if sec:
        return sec
    if _DEV_SECRET is not None:
        return _DEV_SECRET
    path = os.path.join(os.environ.get("NERVE_CONFIG_DIR", "config"), ".jwt_secret")
    try:
        if os.path.exists(path):
            with open(path) as f:
                v = f.read().strip()
            if v:
                _DEV_SECRET = v
                return _DEV_SECRET
        v = secrets.token_urlsafe(48)
        with open(path, "w") as f:
            f.write(v + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        _DEV_SECRET = v
        log.warning("NERVE_JWT_SECRET not set — generated a persistent secret at %s. "
                    "Set NERVE_JWT_SECRET explicitly for production or multi-replica setups.", path)
        return _DEV_SECRET
    except OSError:
        _DEV_SECRET = secrets.token_urlsafe(48)
        log.warning("NERVE_JWT_SECRET not set and %s not writable — using an ephemeral "
                    "secret (sessions reset on restart). Set NERVE_JWT_SECRET.", path)
        return _DEV_SECRET


# --------------------------------------------------------------------------- password hashing
def hash_password(password: str, iterations: int = _PBKDF2_ITERS) -> str:
    """PBKDF2-HMAC-SHA256 -> 'pbkdf2_sha256$<iters>$<salt_b64>$<hash_b64>'."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    b = lambda x: base64.b64encode(x).decode()
    return f"pbkdf2_sha256${iterations}${b(salt)}${b(dk)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, iters, salt_b64, hash_b64 = encoded.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                 base64.b64decode(salt_b64), int(iters))
        return hmac.compare_digest(dk, base64.b64decode(hash_b64))
    except Exception:
        return False


# --------------------------------------------------------------------------- user store
def _users() -> dict:
    """username -> user dict. Source: nerve_config.USERS (config/users.yaml) plus an
    optional NERVE_USERS env override ('user:role:pbkdf2hash;...')."""
    out = {}
    raw = getattr(nerve_config, "USERS", None)
    items = raw.get("users", []) if isinstance(raw, dict) else (raw or [])
    for u in items or []:
        if isinstance(u, dict) and u.get("username"):
            out[u["username"].lower()] = dict(u)
    for ent in os.environ.get("NERVE_USERS", "").split(";"):
        parts = ent.split(":", 2)
        if len(parts) == 3 and parts[0].strip():
            out[parts[0].strip().lower()] = {"username": parts[0].strip(),
                                             "role": parts[1].strip() or "viewer",
                                             "password": parts[2].strip(), "name": parts[0].strip()}
    return out


def get_user(username: str) -> dict | None:
    return _users().get((username or "").strip().lower())


def list_users() -> list:
    return [{"username": u.get("username"), "name": u.get("name", u.get("username")),
             "email": u.get("email", ""), "role": u.get("role", "viewer"),
             "disabled": bool(u.get("disabled"))}
            for u in _users().values()]


# --------------------------------------------------------------------------- lockout
def _lockout_cfg() -> tuple[int, int]:
    c = _auth_cfg()
    return int(c.get("max_failed", 5)), int(c.get("lockout_seconds", 900))


def _locked(identity: str) -> bool:
    max_fail, window = _lockout_cfg()
    now = time.time()
    hits = [t for t in _FAILS.get(identity, []) if now - t < window]
    _FAILS[identity] = hits
    return len(hits) >= max_fail


def _record_fail(identity: str):
    _FAILS.setdefault(identity, []).append(time.time())


def _clear_fails(identity: str):
    _FAILS.pop(identity, None)


# --------------------------------------------------------------------------- authenticate
def authenticate(username: str, password: str, client: str = "") -> dict | None:
    """Return the user (minus secrets) on success, or None. Enforces lockout."""
    ident = f"{(username or '').lower()}@{client}"
    if _locked(ident):
        raise PermissionError("account temporarily locked due to failed attempts")
    u = get_user(username)
    if not u or u.get("disabled") or not u.get("password"):
        _record_fail(ident)
        return None
    if not verify_password(password or "", u["password"]):
        _record_fail(ident)
        return None
    _clear_fails(ident)
    return _public(u)


def _public(u: dict) -> dict:
    return {"username": u.get("username"), "name": u.get("name", u.get("username")),
            "email": u.get("email", ""), "role": u.get("role", "viewer")}


# --------------------------------------------------------------------------- JWT
def issue_token(user: dict, ttl: int | None = None, via: str = "local") -> dict:
    now = int(time.time())
    exp = now + int(ttl if ttl is not None else token_ttl_seconds())
    claims = {"iss": _ISS, "sub": user.get("username") or user.get("sub") or "user",
              "role": user.get("role", "viewer"), "name": user.get("name", ""),
              "email": user.get("email", ""), "via": via, "iat": now, "exp": exp}
    token = jwt.encode(claims, jwt_secret(), algorithm="HS256")
    return {"token": token if isinstance(token, str) else token.decode(),
            "token_type": "Bearer", "expires_at": datetime.fromtimestamp(exp, timezone.utc).isoformat(),
            "expires_in": exp - now, "user": _public({**user, "username": claims["sub"]})}


def decode_token(token: str) -> dict | None:
    """Verify a session JWT. Returns a principal {role, sub, name, via} or None."""
    try:
        c = jwt.decode(token, jwt_secret(), algorithms=["HS256"], issuer=_ISS,
                       options={"require": ["exp", "iat", "sub"]})
    except Exception:
        return None
    return {"role": c.get("role", "viewer"), "sub": c.get("sub"), "name": c.get("name", ""),
            "email": c.get("email", ""), "via": c.get("via", "local"), "token_suffix": token[-4:]}


# --------------------------------------------------------------------------- demo access
def demo_enabled() -> bool:
    env = os.environ.get("NERVE_DEMO_LOGIN")
    if env is not None:
        return env.strip().lower() in ("1", "true", "yes", "on")
    return bool(_auth_cfg().get("demo_login", False))


def demo_user() -> dict:
    d = _auth_cfg().get("demo_user", {}) or {}
    return {"username": d.get("username", "demo"), "name": d.get("name", "Demo (read-only)"),
            "role": d.get("role", "viewer"), "email": ""}


# --------------------------------------------------------------------------- OIDC / SSO (optional)
def _oidc_cfg() -> dict:
    return _auth_cfg().get("oidc", {}) or {}


def oidc_enabled() -> bool:
    env = os.environ.get("NERVE_OIDC_ENABLED")
    if env is not None:
        return env.strip().lower() in ("1", "true", "yes", "on")
    return bool(_oidc_cfg().get("enabled", False))


def _oidc_client_secret() -> str:
    c = _oidc_cfg()
    return os.environ.get(c.get("client_secret_env", "NERVE_OIDC_CLIENT_SECRET"),
                          c.get("client_secret", "")) or ""


def _oidc_discover(issuer: str) -> dict:
    import urllib.request
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    with urllib.request.urlopen(url, timeout=10) as r:  # noqa: S310
        return json.loads(r.read().decode())


def oidc_authorize_url(state: str, nonce: str = "") -> str:
    import urllib.parse
    c = _oidc_cfg()
    issuer = os.environ.get("NERVE_OIDC_ISSUER", c.get("issuer", ""))
    disc = _oidc_discover(issuer)
    params = {"response_type": "code",
              "client_id": os.environ.get("NERVE_OIDC_CLIENT_ID", c.get("client_id", "")),
              "redirect_uri": os.environ.get("NERVE_OIDC_REDIRECT_URI", c.get("redirect_uri", "")),
              "scope": c.get("scopes", "openid profile email"), "state": state}
    if nonce:
        params["nonce"] = nonce
    return disc["authorization_endpoint"] + "?" + urllib.parse.urlencode(params)


def oidc_exchange(code: str) -> dict:
    """Exchange an authorization code for claims and map to a RAT Flea Cortex user. Network call —
    only reachable when OIDC is enabled and configured."""
    import urllib.parse
    import urllib.request
    c = _oidc_cfg()
    issuer = os.environ.get("NERVE_OIDC_ISSUER", c.get("issuer", ""))
    disc = _oidc_discover(issuer)
    data = urllib.parse.urlencode({
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": os.environ.get("NERVE_OIDC_REDIRECT_URI", c.get("redirect_uri", "")),
        "client_id": os.environ.get("NERVE_OIDC_CLIENT_ID", c.get("client_id", "")),
        "client_secret": _oidc_client_secret()}).encode()
    req = urllib.request.Request(disc["token_endpoint"], data=data,
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310
        tok = json.loads(r.read().decode())
    claims = jwt.decode(tok["id_token"], options={"verify_signature": False})  # IdP-signed; userinfo below is authoritative
    # prefer userinfo for a current, trustworthy profile
    try:
        ui = urllib.request.Request(disc["userinfo_endpoint"],
                                    headers={"Authorization": "Bearer " + tok["access_token"]})
        with urllib.request.urlopen(ui, timeout=10) as r:  # noqa: S310
            claims.update(json.loads(r.read().decode()))
    except Exception:
        pass
    return _oidc_user(claims)


def _oidc_user(claims: dict) -> dict:
    c = _oidc_cfg()
    role_claim = c.get("role_claim", "groups")
    role_map = c.get("role_map", {}) or {}
    raw = claims.get(role_claim)
    role = c.get("default_role", "viewer")
    vals = raw if isinstance(raw, list) else [raw] if raw else []
    for v in vals:
        if v in role_map:
            if ROLE_RANK.get(role_map[v], 0) > ROLE_RANK.get(role, 0):
                role = role_map[v]
    return {"username": claims.get("preferred_username") or claims.get("email") or claims.get("sub"),
            "name": claims.get("name", ""), "email": claims.get("email", ""),
            "role": role, "sub": claims.get("sub")}


# --------------------------------------------------------------------------- providers
def providers() -> dict:
    """What the login page should offer."""
    oidc = _oidc_cfg()
    return {"local": True, "demo": demo_enabled(),
            "oidc": {"enabled": oidc_enabled(),
                     "label": oidc.get("label", "Single Sign-On")} if oidc_enabled() else {"enabled": False}}
