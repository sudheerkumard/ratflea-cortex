# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Real decoder/syslog field normalization — validates RAT Flea Cortex ingests the field
names OT decoders and syslog actually emit (function_code, start_address,
register_count, rosctr, service/class/instance, object, device/points, BSD syslog)
and fires the right detections. Driven by samples/validation/expected.yaml."""
import os

import yaml

from app import engine

VAL = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "samples", "validation"))
EXPECTED = yaml.safe_load(open(os.path.join(VAL, "expected.yaml"), encoding="utf-8"))["expected"]


def _lines(proto):
    return open(os.path.join(VAL, f"{proto}.log"), encoding="utf-8").read().splitlines()


def test_real_field_normalization_per_line():
    for proto, rows in EXPECTED.items():
        lines = _lines(proto)
        for r in rows:
            ev, bad = engine.parse(lines[r["line"]])        # per-line: no cross-line reorder
            assert not bad and ev, f"{proto}/{r['label']} did not parse"
            f = ev[0]["f"]
            for k, v in r.get("norm", {}).items():
                assert str(f.get(k)) == str(v), f"{proto}/{r['label']}: {k}={f.get(k)!r} expected {v!r}"


def test_real_field_detections_fire():
    for proto, rows in EXPECTED.items():
        fired = {a["rule"]["id"] for a in engine.analyse("\n".join(_lines(proto)))["alerts"]}
        for r in rows:
            fa = r.get("fires_any")
            if fa:
                assert set(fa) & fired, f"{proto}/{r['label']}: none of {fa} fired (got {sorted(fired)})"


def test_bsd_syslog_is_parsed():
    # a real <pri>Mon DD HH:MM:SS HOST ... line normalizes and detects
    ev, bad = engine.parse("<132>Nov 16 10:22:10 PLC02 protocol=ModbusTCP function_code=06 "
                           "src=10.9.9.9 dst=10.50.1.10 event=UNAUTHORIZED_REGISTER_WRITE severity=HIGH")
    assert not bad and ev[0]["source"] == "ICS"
    assert ev[0]["f"]["proto"] == "modbus" and ev[0]["f"]["fclass"] == "write"


def test_all_protocols_covered():
    # the validation set spans the major OT protocol families
    assert set(EXPECTED) >= {"modbus", "s7comm", "enipcip", "mms", "iec104",
                             "dnp3", "melsec", "opcua", "bacnet", "profinet", "fins"}
