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


# ---------------------------------------------------------------- Phase 2: vendors
def _sample(fn):
    return open(__file__.rsplit("/", 3)[0] + "/config/segmentation/samples/" + fn).read()


def test_fortinet_parser():
    rules = segmentation.parse("fortinet", _sample("fortinet.conf"))
    # Enterprise(ENT-net 10.20/16) -> Process(PROC-net 10.50.1/24) accept, with line + file
    r = next(r for r in rules if r["name"] == "Enterprise-to-Process-direct")
    assert r["action"] == "allow" and "10.20.0.0" in r["src"] and "10.50.1.0" in r["dst"]
    assert r["file"] == "fortinet" and r["line"] > 0
    # all/all expands to any/any
    assert any(x["name"] == "allow-all-temp" and x["src"] == "any" and x["dst"] == "any" for x in rules)


def test_juniper_parser():
    rules = segmentation.parse("juniper", _sample("juniper.conf"))
    # Enterprise(ENT) -> Safety(SIS) permit resolved via address-book
    r = next(r for r in rules if r["name"] == "mgmt")
    assert r["action"] == "allow" and "10.20.0.0" in r["src"] and "10.50.4.0" in r["dst"]


def test_all_vendor_samples_assess():
    rep = segmentation.assess(_r(), segmentation.sample_configs())
    assert rep["planes"]["rules_parsed"] >= 14   # PAN + ASA + Forti + Juniper
    # fortinet + juniper both contribute Enterprise->Safety / Enterprise->Process findings
    assert any(f["category"] == "inbound_to_isolated" for f in rep["findings"])


# ---------------------------------------------------------------- Phase 2: path analysis
def test_path_analysis_traces_rule_file_line():
    configs = segmentation.sample_configs()
    pa = segmentation.path_analysis(configs, _r(), "10.20.4.31", "PLC-BLR-01")
    assert pa["src_zone"] == "Enterprise" and pa["dst_zone"] == "Process"
    assert pa["permitted"] is True and pa["approved"] is False
    # the permitting rule is traced to a file + line
    assert pa["permitting_rules"] and all("file" in r and "line" in r for r in pa["permitting_rules"])
    assert pa["verdict"] in ("latent_exposure", "active_violation_permitted")


def test_path_analysis_in_policy():
    pa = segmentation.path_analysis(segmentation.sample_configs(), _r(), "Control", "Process")
    assert pa["approved"] is True and pa["permitted"] is True and pa["verdict"] == "in_policy"


# ---------------------------------------------------------------- Phase 2: collection
def test_collect_once_loads_configs():
    before = segmentation.COLLECT_STATS["cycles"]
    out = segmentation.collect_once()
    assert out["collected"] >= 1
    assert segmentation.COLLECT_STATS["cycles"] == before + 1
    assert segmentation.current_configs()


def test_phase2_endpoints():
    from fastapi.testclient import TestClient
    from app.main import app
    c = TestClient(app)
    assert "fortinet" in c.get("/api/segmentation/policy").json()["supported_vendors"]
    p = c.get("/api/segmentation/path", params={"src": "10.20.4.31", "dst": "PLC-BLR-01"}).json()
    assert p["src_zone"] == "Enterprise" and p["permitting_rules"]
    assert c.get("/api/segmentation/collector").status_code == 200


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
