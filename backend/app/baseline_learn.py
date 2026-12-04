# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Baseline learning & threshold calibration.

During onboarding, RAT Flea Cortex observes a window of LIVE telemetry and learns what
"normal" looks like, instead of shipping hand-written baselines:

  * flows          — the (source, protocol, operation-class) tuples seen as normal
  * asset_proto    — the (asset, protocol) pairs each device normally speaks
  * control_flows  — known-good (source, dest, class) control operations

It also CALIBRATES each windowed-threshold rule: it measures the busiest normal
window for that rule's candidate events and raises the rule's `count` above the
normal peak (with margin), so steady-state traffic can't trip it while a real
burst still does. Finally it produces a NOISE REPORT: rules that fired during the
supposedly-normal window, i.e. tuning candidates.

This is the mechanism behind "learned during the onboarding baseline window, not
shipped" — the output is reproducible from the telemetry, not authored by hand.
"""
from __future__ import annotations

import os
from collections import Counter

import yaml

from . import data, engine

_CONTROL_CLASSES = ("write", "program", "admin", "safety")
_MARGIN = 1.5            # suggested threshold = ceil(normal_peak * margin) + 1


def _name(v):
    a = engine.asset_of(v)
    return a["name"] if a else (v or "")


def _max_window_count(events: list, by: list, within: float) -> int:
    """Busiest sliding window: max number of events sharing `by` within `within` s."""
    groups: dict = {}
    for e in events:
        key = engine._key_of(e, by)        # same canonical keying the engine uses
        groups.setdefault(key, []).append(e)
    peak = 0
    for evs in groups.values():
        evs.sort(key=lambda x: x["t"])
        i = 0
        for j in range(len(evs)):
            while evs[j]["t"] - evs[i]["t"] > within:
                i += 1
            peak = max(peak, j - i + 1)
    return peak


def learn(logs_text: str) -> dict:
    """Learn baselines + calibrate thresholds from a telemetry window. Pure (no writes)."""
    events, bad = engine.parse(logs_text)
    flows, asset_proto, control = set(), set(), set()
    for e in events:
        if e["source"] != "ICS":
            continue
        f = e["f"]
        proto, cls = f.get("proto"), f.get("fclass")
        # key endpoints exactly as the engine's baseline rules will at detection time
        sname = engine._key_of(e, ["src"])[0]
        dname = engine._key_of(e, ["dst"])[0]
        if proto and cls:
            flows.add((sname, proto, cls))
        if dname and proto:
            asset_proto.add((dname, proto))
        if proto and cls in _CONTROL_CLASSES and sname and dname:
            control.add((sname, dname, cls))

    baselines = {
        "flows": sorted(list(x) for x in flows),
        "asset_proto": sorted(list(x) for x in asset_proto),
        "control_flows": sorted(list(x) for x in control),
    }

    calibration = []
    for r in data.RULES:
        w = r.get("win")
        if not w:
            continue
        by = w.get("by", ["src"])
        within = float(w.get("within", 60))
        cand = [e for e in events if engine._when_match(r, e)]
        peak = _max_window_count(cand, by, within)
        cur = int(w.get("count", 5))
        # keep the rule's authored floor, but ensure it sits above the normal peak
        suggested = cur if peak < cur else int(peak * _MARGIN) + 1
        calibration.append({"rule": r["id"], "name": r["name"], "within_s": within,
                            "normal_peak": peak, "current_count": cur, "suggested_count": suggested,
                            "raised": suggested > cur})

    # noise report: what fires on the (supposedly normal) window right now
    res = engine.analyse(logs_text)
    noise = Counter(a["rule"]["id"] for a in res["alerts"])
    noise_report = [{"rule": rid, "name": next(a["rule"]["name"] for a in res["alerts"] if a["rule"]["id"] == rid),
                     "count": n} for rid, n in noise.most_common()]

    return {"events": len(events), "bad": len(bad),
            "baselines": baselines,
            "counts": {k: len(v) for k, v in baselines.items()},
            "calibration": calibration,
            "raised_thresholds": sum(1 for c in calibration if c["raised"]),
            "noise_report": noise_report}


# --------------------------------------------------------------------------- apply (writes config)
def _baselines_path() -> str:
    from . import nerve_config
    p = nerve_config._PATHS.get("baselines")
    if p:
        return p
    here = os.path.dirname(__file__)
    return os.path.join(here, "..", "..", "config", "engine", "baselines.yaml")


def _rules_path() -> str:
    from . import nerve_config
    return nerve_config._PATHS.get("rules") or os.path.join(
        os.path.dirname(__file__), "..", "..", "config", "engine", "rules.yaml")


_HEADER = (
    "# ==============================================================================\n"
    "#  RAT Flea Cortex(TM) - LEARNED BASELINE (generated by baseline_learn)\n"
    "#  Copyright 2026 Sudheer Kumar. Apache-2.0 (see LICENSE).\n"
    "#\n"
    "#  Learned from a telemetry window during onboarding — NOT hand-authored and NOT\n"
    "#  a customer's shipped known-good. Regenerate with: nervectl baseline-learn <logs> --apply\n"
    "#  Key order matches each rule's `baseline.by`.\n"
    "# ==============================================================================\n\n"
)


def apply(result: dict, write_thresholds: bool = True) -> dict:
    """Write learned baselines.yaml and (optionally) raise calibrated win thresholds in rules.yaml."""
    changed = {"baselines_written": False, "thresholds_raised": 0}
    # 1) baselines.yaml
    bpath = _baselines_path()
    with open(bpath, "w", encoding="utf-8") as fh:
        fh.write(_HEADER)
        fh.write(yaml.safe_dump({"baselines": result["baselines"]}, sort_keys=False,
                                default_flow_style=False, width=1000, allow_unicode=True))
    changed["baselines_written"] = True

    # 2) raise thresholds in rules.yaml (only raise, never lower the authored floor)
    if write_thresholds:
        rpath = _rules_path()
        doc = yaml.safe_load(open(rpath, encoding="utf-8"))
        raise_map = {c["rule"]: c["suggested_count"] for c in result["calibration"] if c["raised"]}
        n = 0
        for r in doc.get("rules", []):
            if r["id"] in raise_map and isinstance(r.get("win"), dict):
                r["win"]["count"] = raise_map[r["id"]]
                n += 1
        if n:
            header = open(rpath, encoding="utf-8").read().split("rules:")[0]

            class _D(yaml.SafeDumper):
                pass
            _D.add_representer(type(None), lambda d, _: d.represent_scalar("tag:yaml.org,2002:null", ""))
            body = yaml.dump(doc, Dumper=_D, sort_keys=False, default_flow_style=False, width=1000, allow_unicode=True)
            open(rpath, "w", encoding="utf-8").write(header + body)
        changed["thresholds_raised"] = n
    return changed
