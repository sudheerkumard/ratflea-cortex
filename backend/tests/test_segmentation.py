"""Segmentation Assurance — NERVE's three-plane (Intent × Permitted × Observed)
reconciliation. Not a config-only validator."""
from app import engine, data, segmentation


def _r():
    return engine.analyse(data.SAMPLE_LOGS)


# ---------------------------------------------------------------- parsers
def test_paloalto_parser():
    rules = segmentation.parse("paloalto", open(
        __file__.rsplit("/", 3)[0] + "/config/segmentation/samples/paloalto.conf").read())
    names = {r["name"] for r in rules}
    assert "TEMP-allow-any" in names
    anyrule = next(r for r in rules if r["name"] == "TEMP-allow-any")
    assert anyrule["src"] == "any" and anyrule["dst"] == "any" and anyrule["action"] == "allow"


def test_cisco_asa_parser():
    rules = segmentation.parse("cisco-asa", open(
        __file__.rsplit("/", 3)[0] + "/config/segmentation/samples/cisco-asa.conf").read())
    # Enterprise(10.20.4.0/24) -> Safety(10.50.4.0/24) permit exists
    assert any(r["action"] == "allow" and "10.20.4.0" in r["src"] and "10.50.4.0" in r["dst"] for r in rules)


def test_unknown_vendor_rejected():
    import pytest
    with pytest.raises(ValueError):
        segmentation.parse("acme-fw", "x")


# ---------------------------------------------------------------- zone resolution
def test_zone_resolution():
    subnets = data.SEGMENTATION["subnets"]
    assert segmentation.zones_for("10.50.1.0/24", subnets) == {"Process"}
    assert "Enterprise" in segmentation.zones_for("any", subnets)


# ---------------------------------------------------------------- reconciliation
def test_three_plane_report():
    rep = segmentation.assess(_r(), segmentation.sample_configs())
    assert rep["planes"]["rules_parsed"] > 0
    assert 0 <= rep["score"] <= 100 and rep["grade"] in ("A", "B", "C", "D", "F")
    cats = {f["category"] for f in rep["findings"]}
    # the deliberately-broad any/any rule must be flagged
    assert "broad_rule" in cats
    # config permits Enterprise->Process (direct rule), which the design never approved
    assert "permitted_not_intended" in cats
    # Cisco rule permits Enterprise->Safety(SIS) — an isolated zone
    assert "inbound_to_isolated" in cats


def test_observed_not_intended_is_the_attack_path():
    # SAMPLE telemetry has Enterprise(10.20.4.31) -> Process(10.50.1.10) flows (the intrusion).
    rep = segmentation.assess(_r(), segmentation.sample_configs())
    oni = [f for f in rep["findings"] if f["category"] == "observed_not_intended"]
    assert any(f["from"] == "Enterprise" and f["to"] == "Process" for f in oni)
    # and it is flagged as also permitted by the config (the path the firewall let through)
    hit = next(f for f in oni if f["from"] == "Enterprise" and f["to"] == "Process")
    assert "permits it" in hit["detail"]


def test_findings_carry_standards():
    rep = segmentation.assess(_r(), segmentation.sample_configs())
    assert all("standards" in f for f in rep["findings"])
    assert any("IEC 62443 SR 5.1" in f["standards"] for f in rep["findings"])


def test_generic_rules_and_endpoint():
    from fastapi.testclient import TestClient
    from app.main import app
    c = TestClient(app)
    assert c.get("/api/segmentation/policy").status_code == 200
    rep = c.get("/api/segmentation/report").json()
    assert "findings" in rep and "score" in rep
    up = c.post("/api/segmentation/assess", json={"configs": [
        {"vendor": "generic", "name": "test", "payload": {"rules": [
            {"name": "ent-to-safety", "action": "allow", "src": "10.20.0.0/16",
             "dst": "10.50.4.0/24", "service": "any"}]}}]})
    assert up.status_code == 200
    assert any(f["category"] == "inbound_to_isolated" for f in up.json()["findings"])
