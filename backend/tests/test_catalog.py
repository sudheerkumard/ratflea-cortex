# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Protocol recognition catalog: tiered counts, port/ethertype identification, and the
honest deep-DPI vs recognized split surfaced over the API."""
from fastapi.testclient import TestClient

from app import nerve_config, data, catalog
from app.main import app

nerve_config.load()
data.apply_config()
client = TestClient(app)


def test_catalog_loads_with_tiered_summary():
    s = catalog.summary()
    assert s["deep_dpi"] == 19                       # the function-code DPI set
    assert s["identify"] >= 300                      # recognized-by-signature protocols
    assert s["device_profiles"] >= 400               # fingerprintable product families
    assert s["recognized_total"] >= 800              # the honest headline number
    assert s["recognized_total"] == s["protocols_total"] + s["device_profiles"]
    assert s["protocols_total"] == s["deep_dpi"] + s["identify"]


def test_every_deep_protocol_is_marked_deep():
    deep = [p for p in catalog.protocols() if p.get("tier") == "deep"]
    assert len(deep) == 19
    # the deep set must match the function-code registry we actually decode
    names = {p["name"] for p in deep}
    assert "Modbus/TCP" in names and "DNP3" in names and "IEC 61850 GOOSE" in names


def test_port_identification():
    assert catalog.identify_port("tcp", 502)["name"] == "Modbus/TCP"
    assert catalog.identify_port("udp", 47808)["name"] == "BACnet/IP"
    assert catalog.identify_port("tcp", 13400)["name"].startswith("DoIP")
    assert catalog.identify_port("tcp", 3389)["name"] == "RDP"      # IT protocol on OT segment
    assert catalog.identify_port("tcp", 65123) is None


def test_ethertype_identification():
    assert catalog.identify_ethertype(0x88b8)["name"] == "IEC 61850 GOOSE"
    assert catalog.identify_ethertype(0x88a4)["name"] == "EtherCAT"
    assert catalog.identify_ethertype(0x1234) is None


def test_no_duplicate_ids_and_real_ports():
    ids = [p["id"] for p in catalog.protocols()] + [d["id"] for d in catalog.device_profiles()]
    assert len(ids) == len(set(ids))                 # unique ids across the catalog
    # port ranges expand correctly
    assert 34963 in {k[1] for k in catalog._PORT_IDX if k[0] == "udp"}  # PROFINET IO 34962-34964


def test_domains_cover_the_ot_universe():
    d = catalog.by_domain()
    for dom in ("industrial", "utility", "building", "process", "iiot", "wireless",
                "medical", "transport", "network"):
        assert d.get(dom, 0) > 0, f"missing domain {dom}"


def test_api_version_reports_protocol_counts():
    v = client.get("/api/version").json()
    assert v["protocols"]["deep_dpi"] == 19
    assert v["protocols"]["recognized_total"] >= 800


def test_api_protocols_list_and_filters():
    r = client.get("/api/protocols").json()
    assert r["summary"]["recognized_total"] >= 800
    assert r["count"] == len(r["protocols"])
    # tier filter
    deep = client.get("/api/protocols?tier=deep").json()
    assert deep["count"] == 19
    # domain filter
    util = client.get("/api/protocols?domain=utility").json()
    assert util["count"] > 0 and all(p["domain"] == "utility" for p in util["protocols"])
    # search
    mod = client.get("/api/protocols?q=modbus").json()
    assert mod["count"] >= 2 and any("Modbus" in p["name"] for p in mod["protocols"])


def test_api_protocols_summary_endpoint():
    s = client.get("/api/protocols/summary").json()
    assert s["summary"]["deep_dpi"] == 19
    assert s["vendors"] > 100
    assert "Deep-DPI" in s["note"]
