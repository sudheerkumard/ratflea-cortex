# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Open-core edition gating tests — run with:  pytest -q  (from backend/)"""
import os
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app import editions

client = TestClient(app)

ENTERPRISE_ENDPOINTS = ["/api/grc", "/api/grc/posture", "/api/fleet", "/api/copilot",
                        "/api/enterprise/ti", "/api/enterprise/siemxdr",
                        "/api/enterprise/pra", "/api/enterprise/exposure"]


@pytest.fixture
def community(monkeypatch):
    monkeypatch.setenv("NERVE_EDITION", "Community")
    yield


@pytest.fixture
def enterprise(monkeypatch):
    monkeypatch.setenv("NERVE_EDITION", "Enterprise")
    yield


# ---------------------------------------------------------------- catalog
def test_editions_catalog_lists_enterprise_features(community):
    r = client.get("/api/editions")
    assert r.status_code == 200
    c = r.json()
    assert c["edition"] == "Community"
    assert c["is_enterprise"] is False
    keys = {f["key"] for f in c["features"]}
    assert {"grc", "fleet", "copilot", "ti", "siemxdr", "pra", "exposure"} <= keys
    # in Community every enterprise feature is listed but locked (that's the upsell)
    assert all(f["locked"] for f in c["features"])
    assert c["counts"]["p0"] == 3 and c["counts"]["p1"] == 4


# ---------------------------------------------------------------- gating
def test_enterprise_endpoints_locked_in_community(community):
    for ep in ENTERPRISE_ENDPOINTS:
        body = client.get(ep).json()
        assert body.get("edition_locked") is True, ep
        assert body.get("edition_required") == "Enterprise"
        assert body.get("value"), ep  # teaser carries the what-you-get bullets


def test_enterprise_endpoints_unlock_in_enterprise(enterprise):
    for ep in ENTERPRISE_ENDPOINTS:
        body = client.get(ep).json()
        assert not body.get("edition_locked"), ep


def test_grc_posture_covers_india_and_cip015(enterprise):
    body = client.get("/api/grc/posture").json()
    names = {f["name"] for f in body["frameworks"]}
    assert any("CIP-015" in n for n in names)
    assert any("India" in n or "CEA" in n for n in names)
    assert 0 <= body["overall_pct"] <= 100


def test_fleet_rolls_up_multiple_sites(enterprise):
    body = client.get("/api/fleet").json()
    assert body["rollup"]["sites"] >= 5
    assert body["rollup"]["assets"] > 1000


def test_edition_resolves_from_env(monkeypatch):
    monkeypatch.setenv("NERVE_EDITION", "Enterprise")
    assert editions.is_enterprise() is True
    monkeypatch.setenv("NERVE_EDITION", "Community")
    assert editions.is_enterprise() is False
    assert editions.enabled("grc") is False      # enterprise feature off in community
    assert editions.enabled("nonexistent") is False


def test_unknown_enterprise_feature_404(community):
    assert client.get("/api/enterprise/bogus").status_code == 404
