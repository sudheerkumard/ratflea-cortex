# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — AI-assisted segmentation policy recommendations.

Enterprise. Where Segmentation Assurance (Community) *reconciles* Intent × Permitted
× Observed and shows the gaps, this generates the **fix**: concrete, least-privilege
conduit rules that cut the most attack paths, each with a rationale, an IEC 62443
zone/conduit mapping, a risk-reduction estimate and a ready-to-review rule line. It
matches the AI-assisted policy recommendations Cisco/Splunk now surface for OT — but
grounded in the live attack-path graph, so the top recommendation is the one that
cuts the most routes to a safety-critical controller.
"""
from __future__ import annotations
from typing import Any

from . import inventory, attackpaths


def _asset(inv: list, name: str) -> dict:
    for a in (inv or []):
        if a.get("name") == name:
            return a
    return {}


def _rank(risk_cut: int, crit: int) -> str:
    s = risk_cut * 20 + crit * 8
    return "P1 — now" if s >= 60 else "P2 — this quarter" if s >= 30 else "P3 — backlog"


def recommendations(result: Any = None) -> dict:
    ap = attackpaths.summary(result)
    inv = inventory.current(result)
    total_paths = max(1, ap["summary"]["paths"])
    recs: list[dict] = []

    # 1) choke points from the live attack-path graph → enforce a conduit there
    for cp in ap["chokepoints"]:
        a = _asset(inv, cp["asset"])
        cut = cp["cuts_paths"]
        recs.append({
            "id": f"SEG-CHOKE-{cp['asset']}",
            "title": f"Enforce a least-privilege conduit at {cp['asset']}",
            "action": "allow-narrow + deny-rest",
            "src": cp.get("zone", ""), "dst": "lower Purdue zones", "proto": "all",
            "rationale": f"{cp['asset']} sits on {cut} reachable IT→OT paths; a conduit that permits "
                         f"only its required flows and denies the rest breaks those routes at once.",
            "iec_62443": "ZCR 3.1 (zones) · ZCR 5.1 (conduits)",
            "paths_cut": cut, "risk_reduction_pct": round(100 * cut / total_paths),
            "confidence": "High", "priority": _rank(cut, a.get("crit", 3)),
            "rule": f'deny ip from zone "{cp.get("zone","")}" to zone "Process,Safety (SIS)" '
                    f'except established+approved ; log',
        })

    # 2) internet-exposed assets → isolate onto a restricted segment
    for a in inv:
        if not a.get("exposed"):
            continue
        recs.append({
            "id": f"SEG-EXPO-{a['name']}",
            "title": f"Isolate internet-exposed {a['name']} onto a restricted segment",
            "action": "isolate + deny-lateral",
            "src": a.get("zone", ""), "dst": "peer OT zones", "proto": "all",
            "rationale": f"{a['name']} ({a.get('role','')}) is internet-exposed with "
                         f"{a.get('kev',0)} KEV and {a.get('cves',0)} CVEs — a prime foothold; deny lateral "
                         f"movement from it into peer OT zones.",
            "iec_62443": "ZCR 5.2 (conduit least-privilege)",
            "paths_cut": 1 if a.get("level", 9) >= 3 else 0,
            "risk_reduction_pct": 8 if a.get("exposed") else 0,
            "confidence": "High" if a.get("kev") else "Medium",
            "priority": _rank(1, a.get("crit", 3)),
            "rule": f'deny ip from host "{a["name"]}" to zone "Control,Process" except approved ; log',
        })

    # 3) a hard write-lock conduit in front of any safety controller
    for a in inv:
        if "safety" in str(a.get("zone", "")).lower() or "sis" in str(a.get("role", "")).lower() \
           or "safety" in str(a.get("role", "")).lower():
            recs.append({
                "id": f"SEG-SIS-{a['name']}",
                "title": f"Write-lock conduit in front of {a['name']} (SIS)",
                "action": "deny-writes + two-person",
                "src": "all zones", "dst": a.get("zone", "Safety (SIS)"), "proto": "OT write",
                "rationale": f"The safety controller {a['name']} must never accept a write except via "
                             f"the key-switch workflow; deny all programming/write traffic and require "
                             f"two-person approval.",
                "iec_62443": "SR 2.1 · ZCR 5.1 · safety conduit",
                "paths_cut": sum(1 for p in ap["paths"] if p["target"] == a["name"]),
                "risk_reduction_pct": 10, "confidence": "High", "priority": "P1 — now",
                "rule": f'deny ot-write from any to host "{a["name"]}" ; alert two-person-approval',
            })

    recs.sort(key=lambda r: (r["paths_cut"], r["risk_reduction_pct"]), reverse=True)
    return {
        "generated": True,
        "summary": {
            "recommendations": len(recs),
            "p1_now": sum(1 for r in recs if r["priority"].startswith("P1")),
            "paths_addressable": sum(r["paths_cut"] for r in recs),
            "based_on_paths": ap["summary"]["paths"],
        },
        "recommendations": recs,
        "note": "Generated from the live attack-path graph — ranked by how many routes to a "
                "safety-critical controller each rule cuts. Review, simulate, then push to the firewall.",
    }
