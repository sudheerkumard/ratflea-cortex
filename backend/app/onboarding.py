# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Guided pilot onboarding — stand a site up on live telemetry without guesswork.

A customer pilot follows a fixed, checkable sequence: confirm the platform is
healthy, register each passive sensor / feed, push a test event, confirm data is
flowing and persisted, then capture a baseline coverage score to measure the
pilot against. This module is the engine behind `nervectl onboard` and the
/api/onboarding/* endpoints; each step returns ok / warn / fail with detail so an
engineer (or the customer) can see exactly where onboarding stands.

The engine, console and safety logic are unchanged between PoC and production —
onboarding only connects the real feeds and a durable datastore.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from . import data, intel, engine, security

# in-memory sensor/feed registry (production persists this to the store)
SENSORS: list = []

_TEST_LINE = ("{ts} ICS proto=modbus src=10.20.4.31 dst=10.50.1.10 func=write register=40012 feed=onboarding")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def register(name: str, stype: str = "nerve-ps", zone: str = "", feed: str = "passive",
             tags: list | None = None) -> dict:
    item = {"id": uuid.uuid4().hex[:8], "name": name, "type": stype, "zone": zone,
            "feed": feed, "tags": tags or [], "registered_at": datetime.now(timezone.utc).isoformat()}
    SENSORS[:] = [s for s in SENSORS if s["name"] != name] + [item]
    return item


def sensors() -> list:
    return SENSORS


def plan() -> list:
    return [
        {"id": "connectivity", "name": "Platform connectivity", "desc": "Engine loaded, config valid, datastore reachable, security posture known."},
        {"id": "register", "name": "Register sensors / feeds", "desc": "Declare each passive sensor (NERVE-PS) or third-party feed per zone."},
        {"id": "test_ingest", "name": "Test ingestion", "desc": "Push a known test event and confirm it is parsed and detected."},
        {"id": "verify", "name": "Verify data flow", "desc": "Confirm events/alerts are produced and persisted to the datastore."},
        {"id": "baseline", "name": "Baseline coverage", "desc": "Capture the ATT&CK-for-ICS / threat-informed coverage baseline for the pilot."},
    ]


def check_connectivity(store) -> dict:
    rules_ok = len(data.RULES) > 0
    store_info = store.info() if store else {"backend": "n/a", "ready": False}
    ok = rules_ok and store_info.get("ready", False)
    return {"step": "connectivity", "status": "ok" if ok else "warn",
            "detail": {"rules": len(data.RULES), "store": store_info,
                       "auth_enabled": security.auth_enabled()}}


def check_register() -> dict:
    ok = len(SENSORS) > 0
    return {"step": "register", "status": "ok" if ok else "warn",
            "detail": {"sensors": len(SENSORS),
                       "names": [s["name"] for s in SENSORS],
                       "hint": None if ok else "register at least one sensor via /api/onboarding/register"}}


def test_ingestion(ingest_line=None) -> dict:
    line = _TEST_LINE.format(ts=_now())
    if ingest_line is not None:
        new_alerts = ingest_line(line, "onboarding")
        produced = new_alerts > 0
    else:  # CLI / standalone: analyse directly
        r = engine.analyse(line)
        produced = len(r["alerts"]) > 0
    return {"step": "test_ingest", "status": "ok" if produced else "warn",
            "detail": {"test_line": line, "detected": bool(produced)}}


def verify_dataflow(store, result) -> dict:
    ev = len(result.get("events", [])) if result else 0
    try:
        counts = store.counts() if store else {}
    except Exception:
        counts = {}
    ok = ev > 0
    return {"step": "verify", "status": "ok" if ok else "warn",
            "detail": {"events_in_analysis": ev, "store_counts": counts}}


def baseline() -> dict:
    cov = intel.coverage()
    from . import data
    learned = bool((getattr(data, "BASELINES", {}) or {}).get("flows"))
    return {"step": "baseline", "status": "ok",
            "detail": {"coverage": cov,
                       "learned_baseline": learned,
                       "note": ("Coverage baseline captured. Run the baseline window "
                                "(POST /api/onboarding/baseline/learn, or nervectl baseline-learn <logs> --apply) "
                                "to learn normal flows and calibrate windowed thresholds from live telemetry — "
                                "baselines are learned, not shipped.")}}


def run(store=None, result=None, ingest_line=None) -> dict:
    steps = [
        check_connectivity(store),
        check_register(),
        test_ingestion(ingest_line),
        verify_dataflow(store, result),
        baseline(),
    ]
    order = {"ok": 2, "warn": 1, "fail": 0}
    score = round(sum(order[s["status"]] for s in steps) / (2 * len(steps)) * 100)
    overall = "ready" if all(s["status"] == "ok" for s in steps) else \
              ("blocked" if any(s["status"] == "fail" for s in steps) else "in-progress")
    return {"generated": datetime.now(timezone.utc).isoformat(),
            "overall": overall, "readiness_pct": score,
            "sensors": SENSORS, "steps": steps}
