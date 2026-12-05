# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Leapfrog Enterprise features — personas, RBA, attack paths, segmentation AI.

Each: locked teaser in Community, live engine under Enterprise.
"""
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

ENDPOINTS = ["/api/copilot/personas", "/api/rba", "/api/attackpaths", "/api/segmentation/recommend"]


def test_locked_in_community(monkeypatch):
    monkeypatch.setenv("NERVE_EDITION", "Community")
    for ep in ENDPOINTS:
        body = client.get(ep).json()
        assert body.get("edition_locked") is True, ep
        assert body.get("value"), ep


def test_personas_live(monkeypatch):
    monkeypatch.setenv("NERVE_EDITION", "Enterprise")
    body = client.get("/api/copilot/personas").json()
    ids = {p["id"] for p in body["personas"]}
    assert {"soc_analyst", "ot_engineer", "ciso"} <= ids
    assert body["default"] in ids


def test_rba_live(monkeypatch):
    monkeypatch.setenv("NERVE_EDITION", "Enterprise")
    body = client.get("/api/rba").json()
    assert body["generated"] is True
    s = body["summary"]
    # dedup collapses the flood into fewer notables than raw alerts
    assert s["notables"] <= s["raw_alerts"]
    assert s["raw_alerts"] > 0
    notes = body["notables"]
    assert notes and notes[0]["risk"] >= s["threshold"]
    assert notes == sorted(notes, key=lambda x: x["risk"], reverse=True)


def test_attackpaths_live(monkeypatch):
    monkeypatch.setenv("NERVE_EDITION", "Enterprise")
    body = client.get("/api/attackpaths").json()
    assert body["generated"] is True
    paths = body["paths"]
    assert paths, "expected reachable IT→OT paths on the demo topology"
    assert paths[0]["route"][0] == "Internet / IT"
    assert paths == sorted(paths, key=lambda p: p["risk"], reverse=True)


def test_segrec_live(monkeypatch):
    monkeypatch.setenv("NERVE_EDITION", "Enterprise")
    body = client.get("/api/segmentation/recommend").json()
    assert body["generated"] is True
    recs = body["recommendations"]
    assert recs, "expected generated segmentation recommendations"
    # grounded in the attack-path graph
    assert body["summary"]["based_on_paths"] >= 1
    assert any(r["paths_cut"] >= 1 for r in recs)


def test_catalog_lists_new_features():
    c = client.get("/api/editions").json()
    keys = {f["key"] for f in c["features"]}
    assert {"rba", "seg_ai"} <= keys
