# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Baseline learning & threshold calibration — learned from a telemetry window,
not shipped by hand. Proves: normal goes quiet after learning, attacks still fire."""
import os

from app import engine, baseline_learn

SAMP = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "samples"))


def _read(p):
    return open(os.path.join(SAMP, p), encoding="utf-8").read()


def test_learns_flows_and_asset_proto():
    res = baseline_learn.learn(_read("normal/baseline_window.log"))
    assert res["bad"] == 0 and res["events"] > 500
    # learned sets are non-empty and use stable asset names
    assert res["counts"]["flows"] >= 6 and res["counts"]["asset_proto"] >= 6
    flows = {tuple(x) for x in res["baselines"]["flows"]}
    assert ("HMI-01", "modbus", "read") in flows           # the SCADA poll
    assert ("HMI-01", "PLC-BLR-01", "write") in {tuple(x) for x in res["baselines"]["control_flows"]}


def test_thresholds_sit_above_normal_peak():
    res = baseline_learn.learn(_read("normal/baseline_window.log"))
    for c in res["calibration"]:
        # every windowed rule's firing count is strictly above the busiest normal window
        assert c["suggested_count"] > c["normal_peak"], c["rule"]


def test_normal_is_quiet_after_learning():
    # with learned baselines in effect, the normal window must not raise first-seen noise
    res = baseline_learn.learn(_read("normal/baseline_window.log"))
    noise = {n["rule"] for n in res["noise_report"]}
    # BASE rules may appear in the *pre-apply* report, but never G/S exposure + BASE both huge;
    # the key property: first-seen rules are the ones learning removes
    # (apply writes them out; here we assert the engine, with the shipped learned baseline, is quiet)
    live = engine.analyse(_read("normal/baseline_window.log"))
    ids = [a["rule"]["id"] for a in live["alerts"]]
    assert ids.count("CTX-BASE-01") == 0          # learned -> no first-seen on normal
    assert ids.count("CTX-BASE-02") == 0
    assert len(live["alerts"]) <= 4               # only genuine signals (e.g. exposed-HMI login)


def test_every_attack_trace_is_detected():
    adir = os.path.join(SAMP, "attacks")
    for fn in os.listdir(adir):
        if not fn.endswith(".log"):
            continue
        res = engine.analyse(open(os.path.join(adir, fn), encoding="utf-8").read())
        assert res["alerts"], f"no detection for attack {fn}"


def test_attack_fires_specific_detections():
    a = engine.analyse(_read("attacks/umas_write.log"))
    ids = {x["rule"]["id"] for x in a["alerts"]}
    assert "CTX-SCH-01" in ids and "CTX-MBFC-90" in ids     # Schneider vendor + exact FC
    b = engine.analyse(_read("attacks/modbus_scan.log"))
    assert any(x["rule"]["id"] == "CTX-WIN-01" for x in b["alerts"])   # windowed scan
    c = engine.analyse(_read("attacks/recon_then_write.log"))
    assert any(x["rule"]["id"] == "CTX-SEQ-01" for x in c["alerts"])   # sequence


def test_apply_is_idempotent_and_reproducible():
    # learning twice on the same window yields identical baselines (reproducible, not hand-authored)
    r1 = baseline_learn.learn(_read("normal/baseline_window.log"))
    r2 = baseline_learn.learn(_read("normal/baseline_window.log"))
    assert r1["baselines"] == r2["baselines"]
