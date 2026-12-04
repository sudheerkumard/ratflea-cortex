# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Physics / process-aware engine — config-driven process models.

Proves the expanded Physics engine fires on physically-implausible but
protocol-valid activity: rate-of-change, interlock mismatch, safety-trip
tampering and loss-of-view flatline. Models come from config/engine/physics.yaml.
"""
from app import engine, data, physics

# telemetry crafted to exercise each physics model (all protocol-valid writes)
PHYS_LOGS = """2026-11-16T09:00:00Z HIST host=HIST-01 asset=PLC-BLR-01 tag=BOILER1.PRESSURE_SP old=1000 new=1280 unit=kPa by=10.40.2.15
2026-11-16T09:01:00Z HIST host=HIST-01 asset=PLC-BLR-01 tag=BOILER1.PRESSURE_TRIP old=1500 new=1250 unit=kPa by=10.40.2.15
2026-11-16T09:02:00Z HIST host=HIST-01 tag=PUMP1.RUN old=0 new=1
2026-11-16T09:02:05Z HIST host=HIST-01 tag=VALVE1.OPEN old=1 new=0
2026-11-16T09:03:00Z HIST host=HIST-01 tag=TURBINE1.RPM old=3600 new=3600
2026-11-16T09:03:10Z HIST host=HIST-01 tag=TURBINE1.RPM old=3600 new=3600
2026-11-16T09:03:20Z HIST host=HIST-01 tag=TURBINE1.RPM old=3600 new=3600
2026-11-16T09:03:30Z HIST host=HIST-01 tag=TURBINE1.RPM old=3600 new=3600"""


def test_physics_models_loaded_from_config():
    assert data.PHYSICS, "physics models should load from config/engine/physics.yaml"
    assert "BOILER1.PRESSURE_SP" in data.PHYSICS.get("models", {})


def test_rate_of_change_fires():
    events, _ = engine.parse(PHYS_LOGS)
    hits = {rid for rid, _e, _d in physics.evaluate(events)}
    assert "CTX-F-03" in hits          # 280 kPa step > 150 kPa/min safe rate


def test_interlock_mismatch_fires():
    events, _ = engine.parse(PHYS_LOGS)
    hits = {rid for rid, _e, _d in physics.evaluate(events)}
    assert "CTX-F-02" in hits          # pump running, discharge valve closed


def test_safety_trip_tamper_fires():
    events, _ = engine.parse(PHYS_LOGS)
    hits = {rid for rid, _e, _d in physics.evaluate(events)}
    assert "CTX-F-08" in hits          # pressure trip lowered below 1400 kPa


def test_flatline_fires():
    events, _ = engine.parse(PHYS_LOGS)
    hits = {rid for rid, _e, _d in physics.evaluate(events)}
    assert "CTX-F-06" in hits          # RPM frozen across 4 readings


def test_physics_flows_through_engine_as_alerts():
    r = engine.analyse(PHYS_LOGS)
    fired = {a["rule"]["id"] for a in r["alerts"]}
    assert {"CTX-F-02", "CTX-F-03", "CTX-F-06", "CTX-F-08"} <= fired
    # physics alerts correlate into incidents like any other detection
    assert r["incidents"]


def test_no_physics_noise_on_clean_setpoint():
    # a small, in-envelope, in-rate setpoint change must NOT trip physics
    clean = "2026-11-16T09:00:00Z HIST host=HIST-01 asset=PLC-BLR-01 tag=BOILER1.PRESSURE_SP old=1000 new=1050 unit=kPa by=10.40.2.10"
    events, _ = engine.parse(clean)
    hits = {rid for rid, _e, _d in physics.evaluate(events)}
    assert "CTX-F-03" not in hits       # 50 kPa step is within the 150 kPa/min rate
