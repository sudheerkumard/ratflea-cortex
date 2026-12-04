# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Threat-intel automation + NLQ hunting."""
from app import engine, data, intel, hunt


def _r():
    return engine.analyse(data.SAMPLE_LOGS)


# ---------------------------------------------------------------- threat intel
def test_intel_loaded_from_config():
    assert intel.indicators(), "indicators should load from config/intel/indicators.yaml"
    assert intel.actors(), "actor map should load"


def test_indicator_match_on_event():
    r = _r()
    hits = intel.enrich(r)["indicator_hits"]
    vals = {h["value"] for h in hits}
    # SAMPLE_LOGS contains these IoCs (vendor jump src, C2 beacon, botnet loader)
    assert "203.0.113.44" in vals or "185.220.101.9" in vals or "45.134.0.9" in vals


def test_attribution_maps_actors():
    r = _r()
    att = intel.attribution(r["alerts"])
    assert att and all({"actor", "techniques"} <= set(a) for a in att)


def test_coverage_is_measurable():
    cov = intel.coverage()
    assert 0 <= cov["attack_ics"]["pct"] <= 100
    assert cov["attack_ics"]["covered"] > 0
    assert "threat_informed" in cov


def test_refresh_records_feeds():
    before = intel.STATS["cycles"]
    out = intel.refresh_once()
    assert out["refreshed"] >= 1
    assert intel.STATS["cycles"] == before + 1


# ---------------------------------------------------------------- NLQ hunting
def test_parse_extracts_structured_filter():
    f = hunt.parse("show me critical OT protocol writes to exposed HMI-01")
    assert f.get("severity") == "Critical"
    assert f.get("engine") == "Protocol"
    assert f.get("domain") == "ot"
    assert f.get("exposed") is True
    assert "HMI-01" in (f.get("host") or [])


def test_run_filters_alerts_by_severity_and_engine():
    r = _r()
    res = hunt.run("critical protocol detections", r)
    assert res["counts"]["alerts"] >= 1
    for a in res["alerts"]:
        assert a["severity"] == "Critical" and a["engine"] == "Protocol"


def test_run_technique_filter():
    r = _r()
    res = hunt.run("detections for T0843", r)
    assert all("T0843" in (a.get("tech") or []) for a in res["alerts"])


def test_library_and_save():
    base = len(hunt.library())
    hunt.save("My exposed hunt", "exposed kev")
    assert len(hunt.library()) == base + 1


def test_hunt_endpoint():
    from fastapi.testclient import TestClient
    from app.main import app
    c = TestClient(app)
    r = c.get("/api/hunt", params={"q": "critical ot"})
    assert r.status_code == 200
    assert "filter" in r.json()
    cov = c.get("/api/intel/coverage")
    assert cov.status_code == 200 and "attack_ics" in cov.json()
