# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""STIX/TAXII/MISP feed loaders -> RAT Flea Cortex indicators, merged live."""
import json

from app import feeds, intel

STIX = json.dumps({"type": "bundle", "objects": [
    {"type": "indicator", "name": "C2", "confidence": 90, "pattern": "[ipv4-addr:value = '91.216.190.5']"},
    {"type": "indicator", "name": "dom", "pattern": "[domain-name:value = 'ot-firmware-update.ru']"},
    {"type": "indicator", "name": "h", "pattern": "[file:hashes.'SHA-256' = 'abcdef1234567890']"},
    {"type": "vulnerability", "name": "v", "external_references": [{"source_name": "cve", "external_id": "CVE-2024-99999"}]}]})
MISP = json.dumps({"Event": {"info": "camp", "Tag": [{"name": 'misp-galaxy:threat-actor="ELECTRUM"'}],
    "Attribute": [{"type": "ip-dst", "value": "45.11.22.33", "to_ids": True},
                  {"type": "sha256", "value": "deadbeefcafe", "to_ids": False}]}})
TAXII = json.dumps({"objects": json.loads(STIX)["objects"]})


def test_parse_stix():
    inds = feeds.load("stix", STIX)
    kinds = {(i["type"], i["value"]) for i in inds}
    assert ("ip", "91.216.190.5") in kinds and ("domain", "ot-firmware-update.ru") in kinds
    assert ("hash", "abcdef1234567890") in kinds and ("cve", "CVE-2024-99999") in kinds
    assert next(i for i in inds if i["type"] == "ip")["confidence"] == "high"   # from confidence 90


def test_parse_taxii_envelope():
    assert len(feeds.load("taxii", TAXII)) >= 3


def test_parse_misp_with_actor():
    inds = feeds.load("misp", MISP)
    ip = next(i for i in inds if i["type"] == "ip")
    assert ip["value"] == "45.11.22.33" and ip["actor"] == "ELECTRUM" and ip["confidence"] == "high"


def test_load_merges_and_matches():
    before = len(intel.indicators())
    r = intel.load_feed({"name": "t", "type": "stix"}, content=STIX)
    assert r["status"] == "loaded" and r["added"] >= 1
    assert len(intel.indicators()) > before
    hits = intel.match_text("outbound to 91.216.190.5")
    assert any(h.get("value") == "91.216.190.5" for h in hits)


def test_airgapped_awaiting_push():
    # an env: url with no pushed content is awaiting_push, not an error
    r = feeds.load_feed({"name": "MISP", "type": "misp", "url": "env:MISP_URL"})
    assert r["status"] == "awaiting_push" and r["loaded"] == 0
