# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Open-core edition tests (Community / open-source build).

The Enterprise *implementation* lives in the private `ratflea-cortex-enterprise`
add-on and is not part of this repo. These tests assert the open-core guarantee:
the catalog still advertises every Enterprise feature (the funnel), but every
Enterprise endpoint returns a locked teaser here — even if someone flips
NERVE_EDITION — because the add-on is not installed.
"""
import pytest
from fastapi.testclient import TestClient
from app.main import app, ENTERPRISE_INSTALLED
from app import editions

client = TestClient(app)

ENTERPRISE_ENDPOINTS = ["/api/grc", "/api/grc/posture", "/api/fleet", "/api/copilot",
                        "/api/enterprise/ti", "/api/enterprise/siemxdr",
                        "/api/enterprise/pra", "/api/enterprise/exposure"]


def test_enterprise_addon_not_in_oss_build():
    """The open-source build ships without the Enterprise add-on."""
    assert ENTERPRISE_INSTALLED is False


def test_catalog_still_advertises_enterprise(monkeypatch):
    monkeypatch.setenv("NERVE_EDITION", "Community")
    c = client.get("/api/editions").json()
    assert c["edition"] == "Community"
    keys = {f["key"] for f in c["features"]}
    assert {"grc", "fleet", "copilot", "ti", "siemxdr", "pra", "exposure"} <= keys
    assert all(f["locked"] for f in c["features"])     # all locked in the OSS build
    assert c["counts"]["p0"] == 4 and c["counts"]["p1"] == 7   # +Early Warning (P0); +RBA, +Seg-AI, +Agentic (P1)


def test_enterprise_endpoints_locked_in_community(monkeypatch):
    monkeypatch.setenv("NERVE_EDITION", "Community")
    for ep in ENTERPRISE_ENDPOINTS:
        body = client.get(ep).json()
        assert body.get("edition_locked") is True, ep
        assert body.get("value"), ep            # teaser carries the what-you-get bullets


def test_endpoints_stay_locked_even_if_edition_flipped(monkeypatch):
    """Flipping NERVE_EDITION cannot unlock features without the add-on installed."""
    monkeypatch.setenv("NERVE_EDITION", "Enterprise")
    for ep in ENTERPRISE_ENDPOINTS:
        body = client.get(ep).json()
        assert body.get("edition_locked") is True, ep


def test_unknown_enterprise_feature_404():
    assert client.get("/api/enterprise/bogus").status_code == 404
