# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Third-party sensor adapters — normalize vendor alerts into RAT Flea Cortex telemetry
and re-detect them through the native engine (sensor-agnostic ingestion)."""
from app import adapters, engine


def test_nozomi_modbus_write_normalizes_and_detects():
    payload = {"name": "Unauthorized Modbus write", "risk": 8.5, "protocol": "Modbus",
               "src_ip": "10.20.4.31", "dst_ip": "10.50.1.10",
               "properties": {"function": "write", "register": "40012"},
               "time": "2026-11-16T09:00:00Z"}
    lines = adapters.normalize("nozomi", payload)
    assert lines and "proto=modbus" in lines[0] and "func=write" in lines[0]
    fired = {a["rule"]["id"] for a in engine.analyse("\n".join(lines))["alerts"]}
    assert "CTX-P-01" in fired            # controller write from non-engineering host


def test_claroty_program_download_detects():
    payload = {"alert_type": "Integrity", "title": "PLC program download", "protocol": "S7",
               "source": {"ip": "10.20.4.31"}, "destination": {"ip": "10.50.1.21"},
               "params": {"operation": "download"}, "severity": "Critical"}
    lines = adapters.normalize("claroty", payload)
    assert "proto=s7comm" in lines[0] and "func=download" in lines[0]
    fired = {a["rule"]["id"] for a in engine.analyse("\n".join(lines))["alerts"]}
    assert "CTX-P-02" in fired            # program download from non-engineering host


def test_dragos_iec104_command_detects():
    payload = {"summary": "Suspicious IEC-104 command", "protocol": "IEC-104",
               "src": "10.60.9.9", "dst": "10.50.3.7",
               "metadata": {"function": "single_command", "point": "breaker1"},
               "severity": "high"}
    lines = adapters.normalize("dragos", payload)
    assert "proto=iec104" in lines[0] and "func=single_command" in lines[0]
    fired = {a["rule"]["id"] for a in engine.analyse("\n".join(lines))["alerts"]}
    assert "CTX-P-06" in fired            # breaker command from non-SCADA source


def test_cef_line_parses():
    cef = ("CEF:0|Nozomi|Guardian|22|VI|Unauthorized write|8|"
           "rt=2026-11-16T09:00:00Z src=10.20.4.31 dst=10.50.1.10 proto=modbus cs2=write")
    lines = adapters.normalize("cef", cef)
    assert lines and "proto=modbus" in lines[0] and "src=10.20.4.31" in lines[0]


def test_batch_and_provenance():
    batch = [
        {"protocol": "Modbus", "src_ip": "10.20.4.31", "dst_ip": "10.50.1.10",
         "properties": {"function": "write"}},
        {"protocol": "s7", "src_ip": "10.20.4.31", "dst_ip": "10.50.1.21",
         "properties": {"function": "cpu_stop"}},
    ]
    lines = adapters.normalize("nozomi", batch)
    assert len(lines) == 2
    assert all("feed=nozomi" in l for l in lines)   # provenance preserved


def test_unknown_vendor_rejected():
    import pytest
    with pytest.raises(ValueError):
        adapters.normalize("acme-sensor", {})


def test_adapter_endpoint_streams():
    from fastapi.testclient import TestClient
    from app.main import app
    c = TestClient(app)
    r = c.post("/api/ingest/adapter", json={"vendor": "nozomi", "payload": {
        "protocol": "Modbus", "src_ip": "10.20.4.31", "dst_ip": "10.50.1.10",
        "properties": {"function": "write", "register": "40012"}}})
    assert r.status_code == 200
    assert r.json()["normalized"] == 1
