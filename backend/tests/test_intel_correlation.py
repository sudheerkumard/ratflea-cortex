# SPDX-License-Identifier: Apache-2.0
"""Asset-aware threat-intel correlation: precise matching, no false positives, confidence."""
from app import intel


def _adv(value, context, **kw):
    return {"type": "cve", "value": value, "context": context,
            "confidence": kw.get("confidence", "high"), **kw}


def test_vendor_wordboundary_no_substring_false_positive():
    # 'ge' must not match inside 'edgeline' (asset) or 'targeting' (advisory)
    adv = _adv("ICSA-1", "Triconex Tricon SIS targeting")
    assert intel._match_strength(adv, {"vendor": "HPE Edgeline", "fw": "2.4"}) is None


def test_cve_year_does_not_collide_with_firmware_year():
    adv = _adv("CVE-2022-1161", "Rockwell Logix firmware tamper")
    # a Microsoft box with fw '2022' must NOT match a 2022 CVE id
    assert intel._match_strength(adv, {"vendor": "Microsoft", "fw": "2022"}) is None


def test_product_match_is_confirmed():
    adv = _adv("CVE-2021-22779", "Schneider Electric Modicon M340/M580 UMAS bypass")
    ms = intel._match_strength(adv, {"vendor": "Schneider M580", "fw": "3.20"})
    assert ms and ms[0] == "product" and ms[1] == "m580"


def test_vendor_match_is_brand_level():
    adv = _adv("CVE-2022-38465", "Siemens SIMATIC S7-1500 private key")
    ms = intel._match_strength(adv, {"vendor": "Siemens TIA", "fw": "v18"})
    assert ms and ms[0] == "vendor"       # TIA workstation: same vendor, not the exact product


def test_synonym_match_rockwell_allen_bradley():
    adv = _adv("CVE-X", "Allen-Bradley ControlLogix flaw")
    ms = intel._match_strength(adv, {"vendor": "Rockwell", "fw": ""})
    assert ms and ms[0] == "vendor"


def test_asset_advisories_demo_is_accurate(monkeypatch):
    monkeypatch.setenv("NERVE_SEED_DEMO", "true")
    r = intel.asset_advisories(None)
    s = r["summary"]
    assert s["matched"] >= 3 and s["confirmed"] >= 2
    # every listed asset carries a match strength + what it matched on
    for adv in r["advisories"]:
        assert adv["match_quality"] in ("confirmed (product)", "same-vendor — verify")
        for a in adv["assets"]:
            assert a["match"] in ("product", "vendor") and a["matched_on"]
    # ranked by priority
    prios = [a["priority"] for a in r["advisories"]]
    assert prios == sorted(prios, reverse=True)


def test_no_assets_no_false_matches(monkeypatch):
    # an advisory for a vendor not present yields nothing (honest zero, not a bluff)
    monkeypatch.setenv("NERVE_SEED_DEMO", "false")
    r = intel.asset_advisories({"events": [
        {"source": "modbus", "ts": "t", "f": {"src": "10.50.1.10", "proto": "modbus"}}]})
    # discovered asset has no vendor from plain modbus -> no vendor-based advisory match
    assert r["summary"]["matched"] == 0
