# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Risk-Based Alerting + dedup.

Enterprise. Matches Splunk Enterprise Security's Risk-Based Alerting (accumulate a
risk score per entity; raise a *risk notable* only when it crosses a threshold) and
Armis VIPR-style consolidation (dedupe the flood of individual alerts into a handful
of prioritised findings). Instead of a wall of 95 alerts, the analyst gets a short,
ranked list of entities that actually matter — each asset-criticality-weighted.
"""
from __future__ import annotations
from typing import Any

from . import data

# risk-notable thresholds on the accumulated, criticality-weighted score
_THRESHOLD = 80
_BANDS = [(240, "Critical"), (150, "High"), (80, "Elevated")]
_SEVW = {"Critical": 1.6, "High": 1.3, "Medium": 1.0, "Low": 0.7, None: 1.0}


def _crit(host: str) -> int:
    for a in (data.ASSETS or []):
        if a.get("name") == host:
            return int(a.get("crit", 2) or 2)
    return 2


def _asset(host: str) -> dict:
    for a in (data.ASSETS or []):
        if a.get("name") == host:
            return a
    return {}


def _band(risk: float) -> str:
    for cut, name in _BANDS:
        if risk >= cut:
            return name
    return "Below threshold"


def summary(result: Any = None) -> dict:
    alerts = (result or {}).get("alerts", []) or []
    ent: dict[str, dict] = {}
    rows = 0                      # host-entity alert rows (the raw flood)
    sigs: set[tuple] = set()     # unique (host, rule) signatures (after dedup)

    for a in alerts:
        rule = a.get("rule", {}) or {}
        rid = rule.get("id") or a.get("id") or "rule"
        name = rule.get("name", "detection")
        sev = rule.get("severity")
        score = float(a.get("score", rule.get("score", 10)) or 10)
        techs = rule.get("tech", []) or []
        for e in (a.get("ents") or []):
            if not str(e).startswith("host:"):
                continue
            host = str(e).split(":", 1)[1]
            rows += 1
            sigs.add((host, rid))
            d = ent.setdefault(host, {"host": host, "risk": 0.0, "events": 0,
                                      "techs": set(), "rules": set(), "reasons": {}})
            d["risk"] += score * _SEVW.get(sev, 1.0) * (0.55 + 0.13 * _crit(host))
            d["events"] += 1
            d["techs"].update(techs)
            d["rules"].add(name)
            d["reasons"][name] = d["reasons"].get(name, 0) + 1

    notables = []
    for host, d in ent.items():
        risk = round(d["risk"])
        if risk < _THRESHOLD:
            continue
        a = _asset(host)
        top = sorted(d["reasons"].items(), key=lambda kv: kv[1], reverse=True)[:3]
        notables.append({
            "entity": host, "risk": risk, "band": _band(risk),
            "role": a.get("role", ""), "zone": a.get("zone", ""), "crit": a.get("crit"),
            "exposed": bool(a.get("exposed")), "kev": int(a.get("kev", 0) or 0),
            "contributing": d["events"],            # raw alerts rolled up
            "unique_rules": len(d["rules"]),
            "techniques": sorted(d["techs"]),
            "dedup_ratio": round(d["events"] / max(1, len(d["rules"])), 1),
            "top_reasons": [{"name": n, "count": c} for n, c in top],
        })
    notables.sort(key=lambda x: x["risk"], reverse=True)

    unique = len(sigs)
    dedup_pct = round(100 * (1 - unique / rows)) if rows else 0
    return {
        "generated": True,
        "summary": {
            "raw_alerts": len(alerts),
            "entity_alert_rows": rows,
            "unique_signatures": unique,
            "dedup_pct": dedup_pct,
            "notables": len(notables),
            "threshold": _THRESHOLD,
        },
        "notables": notables,
        "note": "Risk accumulates per entity and surfaces as a notable only past the "
                "threshold — asset-criticality-weighted, deduped from the raw alert flood.",
    }
