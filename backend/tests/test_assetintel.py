# SPDX-License-Identifier: Apache-2.0
"""Passive asset intelligence: protocol fingerprint + OUI, non-destructive, with confidence."""
from app import assetintel as ai, inventory


def test_proprietary_protocol_sets_vendor_and_type():
    a = ai.enrich({"name": "PLC", "protocols": ["s7"], "vendor": "", "role": "", "level": 3})
    assert a["vendor"] == "Siemens" and a["device_type"] == "PLC" and a["role"] == "controller"
    assert a["level"] == 1 and a["intel_score"] > 0 and a["intel_evidence"]


def test_device_type_without_vendor_for_open_protocol():
    a = ai.enrich({"name": "x", "protocols": ["modbus"], "vendor": "", "role": "", "level": 3})
    assert a["device_type"].startswith("PLC") and a["role"] == "controller"
    assert not a.get("vendor")            # modbus doesn't imply a vendor


def test_substation_and_bms_and_iiot_fingerprints():
    assert ai.enrich({"protocols": ["IEC 61850 GOOSE"]})["role"] == "ied"
    assert ai.enrich({"protocols": ["DNP3"]})["role"] == "rtu"
    assert ai.enrich({"protocols": ["BACnet/IP"]})["role"] == "building"
    assert ai.enrich({"protocols": ["MQTT"]})["role"] == "iiot"


def test_oui_vendor_from_mac():
    assert ai.vendor_from_mac("00:1b:1b:aa:bb:cc") == "Siemens"
    assert ai.vendor_from_mac("00:00:bc:11:22:33") == "Rockwell Automation"
    assert ai.vendor_from_mac("10.0.0.1") is None       # not a MAC
    a = ai.enrich({"name": "d", "ip": "00:90:e8:01:02:03", "protocols": []})
    assert a["vendor"] == "Moxa"


def test_non_destructive_keeps_engine_values():
    a = ai.enrich({"vendor": "Acme", "role": "historian", "device_type": "Server",
                   "protocols": ["s7"], "level": 2})
    assert a["vendor"] == "Acme" and a["role"] == "historian" and a["device_type"] == "Server"
    assert a["level"] == 2                               # not overwritten


def test_coverage_metric():
    assets = [{"vendor": "Siemens", "device_type": "PLC"}, {"device_type": "RTU / IED"}, {}]
    c = ai.coverage(assets)
    assert c["assets"] == 3 and c["with_device_type"] == 2 and c["identified_pct"] == round(100/3, 1)


def test_discover_enriches_inventory(monkeypatch):
    monkeypatch.setenv("NERVE_SEED_DEMO", "false")
    r = {"events": [{"source": "s7", "ts": "t", "f": {"src": "10.50.1.10", "proto": "s7"}},
                    {"source": "dnp3", "ts": "t", "f": {"src": "10.50.3.7", "proto": "dnp3"}}]}
    out = inventory.discover(r)
    by_name = {a["name"]: a for a in out}
    assert by_name["10.50.1.10"]["vendor"] == "Siemens"
    assert by_name["10.50.3.7"]["role"] == "rtu"
