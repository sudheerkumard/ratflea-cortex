# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Enterprise authentication: password hashing, JWT sessions, login/lockout, demo access,
RBAC enforcement through the security middleware (header + SSE query-token), and the
OIDC switch staying inert when disabled."""
import os

import pytest
from fastapi.testclient import TestClient

# deterministic signing secret for the whole module
os.environ["NERVE_JWT_SECRET"] = "test-secret-please-change"

from app import nerve_config, data, auth, security
from app.main import app

nerve_config.load()
data.apply_config()
client = TestClient(app)

ADMIN = ("admin", "Nerve@Admin#2026")
VIEWER = ("viewer", "Nerve@Viewer#2026")


def _token(creds):
    r = client.post("/api/auth/login", json={"username": creds[0], "password": creds[1]})
    assert r.status_code == 200, r.text
    return r.json()["token"]


def test_password_hash_roundtrip_and_rejects_wrong():
    h = auth.hash_password("S3cret!")
    assert h.startswith("pbkdf2_sha256$")
    assert auth.verify_password("S3cret!", h)
    assert not auth.verify_password("nope", h)


def test_login_success_returns_jwt_and_role():
    r = client.post("/api/auth/login", json={"username": "analyst", "password": "Nerve@Analyst#2026"})
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "Bearer" and body["token"].count(".") == 2
    assert body["user"]["role"] == "analyst" and body["expires_in"] > 0


def test_login_rejects_bad_password():
    r = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    assert r.status_code == 401


def test_me_reflects_session_identity():
    tok = _token(ADMIN)
    me = client.get("/api/auth/me", headers={"Authorization": "Bearer " + tok})
    assert me.status_code == 200
    j = me.json()
    assert j["username"] == "admin" and j["role"] == "admin" and "engine_reload" in j["permissions"]
    assert client.get("/api/auth/me").status_code == 401            # no token


def test_providers_and_demo_login():
    p = client.get("/api/auth/providers").json()
    assert p["local"] is True and p["demo"] is True and p["oidc"]["enabled"] is False
    d = client.post("/api/auth/demo")
    assert d.status_code == 200 and d.json()["user"]["role"] == "viewer"


def test_oidc_disabled_returns_404():
    assert client.get("/api/auth/oidc/login").status_code == 404
    assert client.get("/api/auth/oidc/callback?code=x&state=y").status_code == 404


def test_lockout_after_repeated_failures():
    auth._FAILS.clear()
    for _ in range(5):
        client.post("/api/auth/login", json={"username": "responder", "password": "bad"})
    r = client.post("/api/auth/login", json={"username": "responder", "password": "Nerve@Responder#2026"})
    assert r.status_code == 429            # locked even though the password is now correct
    auth._FAILS.clear()


def test_jwt_is_accepted_as_principal_and_rbac_enforced():
    """With auth enabled, a viewer JWT is rejected on an admin route; an admin JWT passes."""
    os.environ["NERVE_AUTH_ENABLED"] = "true"
    try:
        viewer = _token(VIEWER)
        admin = _token(ADMIN)
        body = {"type": "stix", "name": "t", "content": '{"objects":[]}'}
        # no token -> 401
        assert client.post("/api/intel/feeds/load", json=body).status_code == 401
        # viewer -> 403 (insufficient role)
        rv = client.post("/api/intel/feeds/load", json=body, headers={"Authorization": "Bearer " + viewer})
        assert rv.status_code == 403
        # admin -> allowed (200)
        ra = client.post("/api/intel/feeds/load", json=body, headers={"Authorization": "Bearer " + admin})
        assert ra.status_code == 200
    finally:
        os.environ.pop("NERVE_AUTH_ENABLED", None)


def test_sse_stream_accepts_access_token_query_when_auth_on():
    """EventSource can't set headers, so the stream must accept ?access_token=."""
    os.environ["NERVE_AUTH_ENABLED"] = "true"
    try:
        tok = _token(VIEWER)
        # protected without a token
        assert client.get("/api/overview").status_code == 401
        # same route authorized via query token (what the SSE URL carries)
        assert client.get("/api/overview?access_token=" + tok).status_code == 200
    finally:
        os.environ.pop("NERVE_AUTH_ENABLED", None)
