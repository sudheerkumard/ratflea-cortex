# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Physics / process-aware detection — the engine that makes RAT Flea Cortex reason about the
PROCESS, not just the protocol. A command can be perfectly valid on the wire and
still be physically implausible or unsafe for the monitored plant; this module
catches that class of attack.

Models are config-driven (config/engine/physics.yaml -> data.PHYSICS), so adding
or tuning a model for a new plant is a configuration change, not a code release.
Each model is commissioned to the real process envelope during onboarding.

Detections produced (bound to existing Physics-engine rules):
  CTX-F-02  interlock / cross-tag physics mismatch
  CTX-F-03  setpoint step exceeds the allowed rate of change
  CTX-F-06  sensor flatline / frozen value (loss of view)
  CTX-F-08  safety-trip threshold moved toward an unsafe value

evaluate(events) returns [(rule_id, [events], detail), ...] which the detection
engine fires through its normal path, so physics findings correlate, score and
appear exactly like any other RAT Flea Cortex detection.
"""
from __future__ import annotations

from . import data


def _phys() -> dict:
    return getattr(data, "PHYSICS", {}) or {}


def _num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def _cond(ev, c: dict) -> bool:
    """Evaluate a tag condition ({equals|min|max}) against an event's `new` value."""
    v = ev["f"].get("new")
    if "equals" in c:
        return str(v) == str(c["equals"])
    n = _num(v)
    if "min" in c:
        return n is not None and n >= float(c["min"])
    if "max" in c:
        return n is not None and n <= float(c["max"])
    return True


def evaluate(events: list) -> list:
    """Run all configured process-physics models over the parsed events."""
    cfg = _phys()
    out: list = []
    hist = [e for e in events if e["source"] == "HIST" and not e["f"].get("action")]
    if not hist:
        return out

    # time-ordered series per process tag
    series: dict = {}
    for e in sorted(hist, key=lambda e: e["t"]):
        tag = e["f"].get("tag")
        if tag:
            series.setdefault(tag, []).append(e)

    # ---- CTX-F-03: rate of change -------------------------------------------
    models = cfg.get("models", {}) or {}
    for tag, evs in series.items():
        m = models.get(tag)
        if not m or m.get("max_rate_per_min") is None:
            continue
        rate = float(m["max_rate_per_min"])
        unit = m.get("unit", "")
        for i, e in enumerate(evs):
            new, old = _num(e["f"].get("new")), _num(e["f"].get("old"))
            step = abs(new - old) if (new is not None and old is not None) else None
            if i > 0:
                pv = _num(evs[i - 1]["f"].get("new"))
                dt_min = max((e["t"] - evs[i - 1]["t"]) / 60.0, 1.0 / 60)
                if pv is not None and new is not None:
                    step = max(step or 0.0, abs(new - pv) / dt_min)
            if step is not None and step > rate:
                out.append(("CTX-F-03", [e],
                            f"{tag} moved {step:g} {unit}/min; max safe rate {rate:g} {unit}/min"))

    # ---- CTX-F-02: interlocks (cross-tag physics mismatch) -------------------
    latest = {}
    for e in hist:
        tag = e["f"].get("tag")
        if tag:
            latest[tag] = e            # last value seen wins
    for il in cfg.get("interlocks", []) or []:
        w, rq = il.get("when", {}), il.get("require", {})
        wt = latest.get(w.get("tag"))
        if not wt or not _cond(wt, w):
            continue
        rt = latest.get(rq.get("tag"))
        if rt is None or not _cond(rt, rq):
            evs = [wt] + ([rt] if rt is not None else [])
            out.append(("CTX-F-02", evs,
                        il.get("detail") or f"Interlock '{il.get('name')}' violated"))

    # ---- CTX-F-08: safety-trip threshold moved toward unsafe -----------------
    trips = cfg.get("safety_trips", []) or []
    for e in hist:
        tag, new = e["f"].get("tag"), _num(e["f"].get("new"))
        if new is None:
            continue
        for tr in trips:
            if tr.get("tag") != tag:
                continue
            unit = tr.get("unit", "")
            if tr.get("min") is not None and new < float(tr["min"]):
                out.append(("CTX-F-08", [e],
                            f"Safety trip {tag} lowered to {new:g} {unit} (safe minimum {tr['min']})"))
            if tr.get("max") is not None and new > float(tr["max"]):
                out.append(("CTX-F-08", [e],
                            f"Safety trip {tag} raised to {new:g} {unit} (safe maximum {tr['max']})"))

    # ---- CTX-F-06: flatline / frozen value (loss of view) --------------------
    fl = cfg.get("flatline", {}) or {}
    if fl:
        rep = int(fl.get("repeats", 4))
        ignore_sp = bool(fl.get("ignore_setpoints", True))
        trip_tags = {tr.get("tag") for tr in trips}
        for tag, evs in series.items():
            if ignore_sp and tag.endswith("_SP"):
                continue
            if tag in trip_tags:
                continue
            vals = [e["f"].get("new") for e in evs if e["f"].get("new") is not None]
            if len(vals) >= rep and len(set(vals[-rep:])) == 1:
                out.append(("CTX-F-06", evs[-rep:],
                            f"{tag} frozen at {vals[-1]} across {rep} readings (possible loss of view)"))
    return out
