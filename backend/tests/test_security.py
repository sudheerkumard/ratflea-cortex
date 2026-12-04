# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Auth + RBAC tests. Auth is off by default (demo); these force it on via env."""
import importlib
import os

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("NERVE_AUTH_ENABLED", "true")
    monkeypatch.setenv("NERVE_API_KEYS", "k-view:viewer,k-admin:admin")
    # reimport app so middleware picks up env at construction
    from app import main
    importlib.reload(main)
    return TestClient(main.app)


def test_health_and_ready_are_open(client):
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/ready").status_code == 200


def test_reads_require_key(client):
    assert client.get("/api/incidents").status_code == 401
    assert client.get("/api/incidents", headers={"X-API-Key": "k-view"}).status_code == 200


def test_rbac_blocks_low_role_on_mutation(client):
    assert client.post("/api/engine/reload", headers={"X-API-Key": "k-view"}).status_code == 403
    assert client.post("/api/engine/reload", headers={"X-API-Key": "k-admin"}).status_code == 200


def test_security_headers_present(client):
    r = client.get("/api/health")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert "X-Request-ID" in r.headers


def test_default_is_open(monkeypatch):
    # with auth disabled (default), reads work with no key
    monkeypatch.delenv("NERVE_AUTH_ENABLED", raising=False)
    from app import main
    importlib.reload(main)
    c = TestClient(main.app)
    assert c.get("/api/incidents").status_code == 200
