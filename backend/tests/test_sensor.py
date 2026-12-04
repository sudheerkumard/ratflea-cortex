# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

NERVE-PS passive sensor + canonical wire decoder tests. Packets are built
in-memory with scapy (no third-party captures are shipped or read)."""
from scapy.all import Ether, IP, TCP, UDP, Dot1Q, Raw

from app import wire, sensor


def _modbus(fc, start=None, qty=None, dport=502):
    # MBAP: transaction(2) proto(2) length(2) unit(1) + PDU: function(1) [addr(2) qty(2)]
    pdu = bytes([fc])
    if start is not None:
        pdu += start.to_bytes(2, "big")
    if qty is not None:
        pdu += qty.to_bytes(2, "big")
    mbap = (1).to_bytes(2, "big") + (0).to_bytes(2, "big") + (len(pdu) + 1).to_bytes(2, "big") + bytes([1])
    return Ether() / IP(src="10.0.0.9", dst="10.0.0.5") / TCP(sport=40000, dport=dport) / Raw(mbap + pdu)


def test_wire_decodes_modbus_write_single_register():
    f = wire.decode_packet(_modbus(0x06, start=0x0001, qty=0x00FF))
    assert f["protocol"] == "ModbusTCP"
    assert f["function_code"] == 6
    assert f["start_address"] == 1
    assert f["unit_id"] == 1
    assert f["src"] == "10.0.0.9" and f["dst"] == "10.0.0.5"


def test_wire_decodes_modbus_read_holding_registers():
    f = wire.decode_packet(_modbus(0x03, start=0x0000, qty=0x000A))
    assert f["function_code"] == 3
    assert f["register_count"] == 10


def test_wire_identifies_by_source_port_too():
    # response direction: OT device -> HMI, source port 502
    f = wire.decode_packet(_modbus(0x03, dport=51000))  # dport unknown
    assert f is None  # neither port is 502 here
    pkt = Ether() / IP(src="10.0.0.5", dst="10.0.0.9") / TCP(sport=502, dport=51000) / Raw(
        (1).to_bytes(2, "big") + b"\x00\x00\x00\x04\x01\x03\x02\xaa\xbb")
    f = wire.decode_packet(pkt)
    assert f["protocol"] == "ModbusTCP"


def test_wire_decodes_goose_as_monitor_service():
    pkt = Ether(type=0x88B8) / Raw(b"\x00\x01" + b"\x00" * 20)
    f = wire.decode_packet(pkt)
    assert f["protocol"] == "IEC 61850 GOOSE"
    assert f["service"] == "publish"


def test_wire_decodes_vlan_tagged_l2_industrial():
    pkt = Ether() / Dot1Q(type=0x88A4) / Raw(b"\x00" * 16)   # EtherCAT over VLAN
    f = wire.decode_packet(pkt)
    assert f["protocol"] == "EtherCAT"
    assert f["service"] == "mailbox"


def test_wire_ignores_non_ot_traffic():
    assert wire.decode_packet(Ether() / IP() / TCP(dport=443) / Raw(b"GET /")) is None


def test_to_line_quotes_values_with_spaces():
    line = wire.to_line("2026-01-01T00:00:00Z", {"protocol": "IEC 61850 MMS", "service": "read"})
    assert 'protocol="IEC 61850 MMS"' in line
    assert "service=read" in line
    assert line.startswith("2026-01-01T00:00:00Z ICS ")


def test_sensor_decode_packets_emits_lines_and_counts():
    pkts = [_modbus(0x06, start=1, qty=1), _modbus(0x10, start=2, qty=3),
            Ether() / IP() / TCP(dport=443) / Raw(b"x")]   # last is non-OT, dropped
    st = {"packets": 0, "decoded": 0, "forwarded": 0, "protocols": {}}
    lines = sensor.decode_packets(pkts, stats=st)
    assert len(lines) == 2
    assert st["packets"] == 3 and st["decoded"] == 2
    assert st["protocols"]["ModbusTCP"] == 2
    assert all("protocol=ModbusTCP" in ln for ln in lines)


def test_sensor_forward_is_noop_without_reachable_collector():
    st = {"packets": 0, "decoded": 0, "forwarded": 0, "protocols": {}}
    # unroutable collector -> forward swallows the error and returns 0 forwarded
    sent = sensor.forward(["2026-01-01T00:00:00Z ICS protocol=ModbusTCP function_code=6"],
                          "http://127.0.0.1:0/api/ingest/telemetry", stats=st)
    assert sent == 0 and st["forwarded"] == 0


def test_telemetry_endpoint_closes_sensor_to_engine_loop():
    """Sensor-decoded telemetry POSTed to the collector streams through the engine."""
    from fastapi.testclient import TestClient
    from app.main import app
    from app import ingest

    client = TestClient(app)
    pkts = [_modbus(0x06, start=1, qty=1), _modbus(0x10, start=2, qty=3)]
    lines = sensor.decode_packets(pkts)
    assert lines
    before = ingest.HUB.stats["received"]
    r = client.post("/api/ingest/telemetry", json={"lines": "\n".join(lines), "sensor": "ps-lab-1"})
    assert r.status_code == 200
    body = r.json()
    assert body["sensor"] == "ps-lab-1"
    assert body["ingested"] == len(lines)
    assert ingest.HUB.stats["received"] == before + len(lines)
