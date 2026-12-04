# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Guided onboarding + compliance evidence export."""
from app import engine, data, onboarding, compliance_export, store


def _r():
    return engine.analyse(data.SAMPLE_LOGS)


# ---------------------------------------------------------------- onboarding
def test_plan_has_five_steps():
    assert [s["id"] for s in onboarding.plan()] == \
        ["connectivity", "register", "test_ingest", "verify", "baseline"]


def test_register_sensor():
    onboarding.SENSORS.clear()
    s = onboarding.register("NERVE-PS-01", "nerve-ps", "Control", "passive")
    assert s["name"] == "NERVE-PS-01" and len(onboarding.sensors()) == 1


def test_run_report_structure():
    st = store.make_store()
    rep = onboarding.run(st, _r(), None)
    assert set(rep) >= {"overall", "readiness_pct", "steps", "sensors"}
    assert 0 <= rep["readiness_pct"] <= 100
    assert len(rep["steps"]) == 5
    # baseline step carries a coverage score
    assert rep["steps"][-1]["detail"]["coverage"]["attack_ics"]["covered"] > 0


def test_test_ingestion_detects_on_sample():
    step = onboarding.test_ingestion(None)   # standalone analyse path
    assert step["detail"]["detected"] is True


def test_onboarding_endpoints():
    from fastapi.testclient import TestClient
    from app.main import app
    c = TestClient(app)
    assert c.get("/api/onboarding/plan").status_code == 200
    rep = c.get("/api/onboarding/status").json()
    assert "readiness_pct" in rep


# ---------------------------------------------------------------- compliance export
def test_bundle_maps_detections_to_controls():
    bundle = compliance_export.build(_r(), store.make_store())
    assert bundle["evidence_manifest"]["sha256"]
    # at least one control should be evidenced by a live detection via SR mapping
    assert any(c.get("detection_count", 0) > 0 for c in bundle["controls"])


def test_framework_filter():
    bundle = compliance_export.build(_r(), None, framework="IEC 62443")
    assert bundle["framework"] == "IEC 62443"
    assert all("62443" in f["fw"] for f in bundle["frameworks"])


def test_renderers():
    bundle = compliance_export.build(_r(), None)
    csv, m1 = compliance_export.render(bundle, "csv")
    md, m2 = compliance_export.render(bundle, "md")
    html, m3 = compliance_export.render(bundle, "html")
    assert m1 == "text/csv" and "framework" in csv.splitlines()[0]
    assert m2 == "text/markdown" and md.startswith("# RAT Flea Cortex")
    assert m3 == "text/html" and "<table>" in html


def test_export_endpoint():
    from fastapi.testclient import TestClient
    from app.main import app
    c = TestClient(app)
    j = c.get("/api/compliance/export", params={"fmt": "json"})
    assert j.status_code == 200 and "evidence_manifest" in j.json()
    md = c.get("/api/compliance/export", params={"fmt": "md", "framework": "NERC CIP"})
    assert md.status_code == 200 and "RAT Flea Cortex" in md.text
