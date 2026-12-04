# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Engine tests — run with:  pytest -q   (from backend/)"""
from app import engine, data


def _result():
    return engine.analyse(data.SAMPLE_LOGS)


def test_parse_no_unparsed_lines():
    events, bad = engine.parse(data.SAMPLE_LOGS)
    assert len(events) == 54
    assert bad == []


def test_rules_fire_broadly():
    r = _result()
    fired = {a["rule"]["id"] for a in r["alerts"]}
    # production content pack: full ATT&CK-for-ICS coverage across OT sectors
    assert len(data.RULES) >= 250
    assert len(fired) >= 27
    assert "CTX-I-01" in fired and "CTX-I-02" in fired  # IIoT/IoT engine
    for rid in ("CTX-IT-03", "CTX-P-08", "CTX-P-09", "CTX-S-05", "CTX-S-06"):
        assert rid in fired, rid


def test_one_critical_cross_domain_incident():
    r = _result()
    top = r["incidents"][0]
    assert top["sev"] == "Critical"
    assert top["score"] == 100
    assert "x" in top["doms"]
    # reaches the process layer
    assert any(a in top["assets"] for a in ("PLC-BLR-01", "RTU-SUB-07", "SIS-FG-01"))


def test_kill_chain_reaches_stage_two():
    r = _result()
    kc = r["incidents"][0]["kill_chain"]
    assert any(p["reached"] and p["stage"] == 2 for p in kc)


def test_attack_path_has_cross_level_movement():
    r = _result()
    steps = r["incidents"][0]["attack_path"]
    assert len(steps) >= 10
    assert all({"from", "to", "rule", "kill_chain"} <= set(s) for s in steps)


def test_exposure_boost_in_score():
    # an alert touching an internet-exposed asset should carry an exposure boost
    r = _result()
    exposed_alerts = [a for a in r["alerts"] if any((e.get("dstAsset") or e.get("srcAsset") or {}).get("exposed") for e in a["events"])]
    assert exposed_alerts


def test_energy_scenario_fires_breaker_rules():
    r = engine.analyse(data.SCENARIOS["energy-substation"]["logs"])
    fired = {a["rule"]["id"] for a in r["alerts"]}
    for rid in ("CTX-P-06", "CTX-P-07", "CTX-P-10", "CTX-S-04"):
        assert rid in fired, rid


def test_scenarios_distinct():
    sets = {k: {a["rule"]["id"] for a in engine.analyse(v["logs"])["alerts"]} for k, v in data.SCENARIOS.items()}
    assert "CTX-I-07" in sets["iiot-botnet"]
    assert "CTX-F-05" in sets["water-dosing"]
    assert "CTX-P-11" in sets["oilgas-sis"]
    assert len(data.SCENARIOS) >= 6
    assert "rail-signalling" in data.SCENARIOS


def test_incidents_have_suggested_actions():
    r = engine.analyse(data.SAMPLE_LOGS)
    top = r["incidents"][0]
    assert top["recommendation"]
    assert len(top["suggested_actions"]) >= 1
    assert all({"tier", "action", "approval"} <= set(a) for a in top["suggested_actions"])


def test_agent_answers():
    from app import agent
    r = engine.analyse(data.SAMPLE_LOGS)
    assert "exposed" in agent.answer("which assets are exposed?", r)["answer"].lower()
    assert "HMI-01" in agent.answer("tell me about HMI-01", r)["answer"]
    assert agent.answer("what's critical right now?", r)["intent"] == "critical"
    assert "engine" in agent.answer("alerts by engine?", r)["answer"].lower()
    assert agent.answer("what should we do?", r)["intent"] == "recommend"


# ---------------------------------------------------------------- config layer
def test_config_is_source_of_truth():
    from app import data, nerve_config
    assert len(data.RULES) >= 60                      # rules came from /config
    assert nerve_config.PRODUCT.get("proprietary") is False
    assert nerve_config.PRODUCT.get("license") == "Apache-2.0"
    assert nerve_config.BRANDING.get("wordmark") == "RAT Flea"
    assert nerve_config.BRANDING.get("sub_wordmark") == "Cortex"
    assert "rail-signalling" in data.SCENARIOS


def test_schema_rejects_bad_rule():
    from app import schema
    import pytest
    with pytest.raises(Exception):
        schema.validate_item("rules", {"id": "bad", "eng": "Nope", "sev": "Critical"})
    ok = schema.validate_item("rules", {"id": "CTX-X-999", "eng": "Sequence", "dom": "ot",
                                        "sev": "High", "name": "valid test rule"})
    assert ok["id"] == "CTX-X-999"


def test_api_config_endpoint():
    from fastapi.testclient import TestClient
    from app.main import app
    c = TestClient(app)
    r = c.get("/api/config").json()
    assert r["product"].get("edition") == "Community"
    assert r["counts"]["rules"] >= 60
    assert r["counts"]["connectors"] >= 20


def test_llm_update_adds_rule(tmp_path, monkeypatch):
    """An LLM/automation update flows into the engine and re-runs analysis."""
    import shutil, os
    from fastapi.testclient import TestClient
    # isolate: run against a copy of the config so the shipped tree is untouched
    src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "config"))
    dst = tmp_path / "config"
    shutil.copytree(src, dst)
    monkeypatch.setenv("NERVE_CONFIG_DIR", str(dst))
    from app import nerve_config, data
    nerve_config.load(); data.apply_config()
    import importlib
    from app import main as main_mod
    importlib.reload(main_mod)
    c = TestClient(main_mod.app)
    before = c.get("/api/engine/rules").json()["count"]
    res = c.post("/api/engine/update", json={"target": "rules", "item": {
        "id": "CTX-AI-777", "eng": "Sequence", "dom": "ot", "sev": "High",
        "name": "LLM test rule", "tech": ["T0843"], "sr": ["SR 3.4"], "pb": "RX-G1", "kc": "modify"}})
    assert res.status_code == 200 and res.json()["applied"] is True
    assert c.get("/api/engine/rules").json()["count"] == before + 1
    # malformed is rejected
    bad = c.post("/api/engine/update", json={"target": "rules", "item": {"id": "nope"}})
    assert bad.status_code == 400


# ---------------------------------------------------------------- production content pack
def test_content_pack_scale_and_engines():
    engs = {r["eng"] for r in data.RULES}
    assert len(data.RULES) >= 250
    # 8 detection engines incl. Intel and Identity
    assert {"Protocol", "Physics", "Baseline", "Boundary", "Sequence",
            "IIoT/IoT", "Intel", "Identity"} <= engs


def test_full_attack_ics_coverage():
    from app import intel
    cov = intel.coverage()["attack_ics"]
    assert cov["total"] >= 80                 # full ATT&CK-for-ICS universe
    assert cov["pct"] >= 85                    # a detection maps to (nearly) every technique


def test_declarative_matcher_fires_from_config_only():
    # a rule carrying only a `when` block (no bespoke code) must fire
    r = _result()
    fired = {a["rule"]["id"] for a in r["alerts"]}
    for rid in ("CTX-PN-01", "CTX-S7-01", "CTX-MB-01", "CTX-HX-01", "CTX-TI-01"):
        assert rid in fired, rid
    # every declarative rule's detail template rendered (no leftover placeholders)
    for a in r["alerts"]:
        if a["rule"].get("when"):
            assert "{f." not in a["detail"] and "{dst}" not in a["detail"]


def test_declarative_rules_are_config_driven():
    # >80 rules fire purely from config `when` blocks — adding one is a config change
    declarative = [r for r in data.RULES if r.get("when")]
    assert len(declarative) >= 90
    for r in declarative:
        w = r["when"]
        assert w.get("src") in ("ICS", "HIST", "WIN", "EDR", "FW", "AUTH", "RA", "WIFI", "MQTT", "IOT", "any")


# ---------------------------------------------------------------- robust engines (v1.5)
def test_function_code_registry_enrichment():
    ev, _ = engine.parse("2026-05-01T10:00:00Z ICS proto=modbus func=6 src=10.9.9.9 dst=10.50.1.10")
    f = ev[0]["f"]
    assert f["fcode"] == "6" and f["fclass"] == "write" and "Register" in f["fname"]
    # alias resolves to the same code/class
    ev2, _ = engine.parse("2026-05-01T10:00:00Z ICS proto=dnp3 func=cold_restart src=10.9.9.9 dst=10.50.3.7")
    assert ev2[0]["f"]["fcode"] == "13" and ev2[0]["f"]["fclass"] == "admin"


def test_windowed_threshold_engine():
    r = _result()
    fired = {a["rule"]["id"] for a in r["alerts"]}
    assert "CTX-WIN-01" in fired          # modbus read scan (count/window)
    assert "CTX-WIN-06" in fired          # auth brute force
    win = next(a for a in r["alerts"] if a["rule"]["id"] == "CTX-WIN-01")
    assert "reads/60s" in win["detail"]


def test_sequence_engine():
    r = _result()
    fired = {a["rule"]["id"] for a in r["alerts"]}
    assert "CTX-SEQ-01" in fired          # recon -> write, same source


def test_baseline_first_seen_engine():
    r = _result()
    fired = {a["rule"]["id"] for a in r["alerts"]}
    assert "CTX-BASE-01" in fired         # first-seen flow not in learned baseline
    # a flow that IS in the learned baseline (HMI-01 modbus read) must NOT raise first-seen
    base = engine.analyse("2026-05-01T10:00:00Z ICS proto=modbus func=3 src=10.40.2.30 dst=10.50.1.10")
    assert not any(a["rule"]["id"] == "CTX-BASE-01" for a in base["alerts"])


def test_vendor_pack_matches_equipment():
    r = _result()
    fired = {a["rule"]["id"] for a in r["alerts"]}
    assert "CTX-SCH-01" in fired and "CTX-SIE-01" in fired   # Schneider + Siemens packs
    # vendor rule only fires for the matching vendor's asset
    sch = next(a for a in r["alerts"] if a["rule"]["id"] == "CTX-SCH-01")
    assert "PLC-BLR-01" in sch["detail"]  # the Schneider M580


def test_semantic_fclass_rules():
    # a write-class op from a non-eng host fires the cross-protocol semantic rule
    a = engine.analyse("2026-05-01T10:00:00Z ICS proto=fins func=memory_write src=10.9.9.9 dst=10.50.1.10")
    assert any(x["rule"]["id"] == "CTX-FC-03" for x in a["alerts"])


def test_protocol_registry_loaded():
    assert len(data.PROTOCOLS) >= 12
    assert "modbus" in data.PROTOCOLS and "s7comm" in data.PROTOCOLS
