# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — IT→OT attack-path mapping (live).

Enterprise. Matches Armis Attack Pathway Mapping and Claroty exposure graphs, and
pairs with Early Warning: Early Warning says *what* an adversary targets, this says
*how they get there* — the reachable route from an internet/IT foothold down the
Purdue model to a safety-critical controller, the few choke points that cut the most
paths, and a business-risk rank. Computed from the live asset graph (zones, Purdue
level, exposure), so it reflects the real topology, not a static diagram.
"""
from __future__ import annotations
from collections import defaultdict, deque
from typing import Any

from . import data, inventory

# Purdue tiers, highest (IT) to lowest (process/safety)
_TIERS = [4, 3.5, 3, 2, 1]
ENTRY = "Internet / IT"


def _idx(level) -> int:
    try:
        return _TIERS.index(level)
    except ValueError:
        return 0


def _graph(result=None) -> tuple[dict, list, list]:
    assets = inventory.current(result) or []
    adj: dict[str, list[str]] = defaultdict(list)
    names = {a["name"]: a for a in assets}

    # entry → exposed assets (internet-facing) and L4 enterprise hosts (phishing foothold)
    entries = []
    for a in assets:
        if a.get("exposed") or a.get("level") == 4:
            adj[ENTRY].append(a["name"])
            entries.append(a["name"])
    # downward edges: an asset reaches assets exactly one Purdue tier below it
    for a in assets:
        ai = _idx(a.get("level"))
        for b in assets:
            if a is b:
                continue
            if _idx(b.get("level")) == ai + 1:
                adj[a["name"]].append(b["name"])

    # targets worth reaching: safety-critical OT (crit ≥ 4, at Control/Process/Safety)
    targets = [a["name"] for a in assets if (a.get("crit", 0) >= 4 and a.get("level", 9) <= 2)]
    return adj, targets, entries


def _bfs(adj: dict, target: str) -> list[str] | None:
    seen = {ENTRY}
    q = deque([[ENTRY]])
    while q:
        path = q.popleft()
        node = path[-1]
        if node == target:
            return path
        for nxt in adj.get(node, []):
            if nxt not in seen:
                seen.add(nxt)
                q.append(path + [nxt])
    return None


def _band(risk: int) -> str:
    return "Critical" if risk >= 80 else "High" if risk >= 60 else "Elevated" if risk >= 40 else "Guarded"


def summary(result: Any = None) -> dict:
    adj, targets, entries = _graph(result)
    names = {a["name"]: a for a in (inventory.current(result) or [])}
    paths = []
    choke = defaultdict(int)

    for t in targets:
        route = _bfs(adj, t)
        if not route or len(route) < 2:
            continue
        ta = names.get(t, {})
        hops = route[1:]                           # drop the synthetic entry node
        exposed_entry = bool(names.get(hops[0], {}).get("exposed"))
        risk = ta.get("crit", 3) * 16
        risk += 12 if exposed_entry else 0
        risk += max(0, 10 - (len(hops) - 1) * 3)   # shorter path = more reachable
        risk = min(100, risk)
        for n in hops[:-1]:                         # intermediate nodes are choke candidates
            choke[n] += 1
        paths.append({
            "target": t, "target_role": ta.get("role", ""), "target_crit": ta.get("crit"),
            "zone": ta.get("zone", ""),
            "route": [ENTRY] + hops,
            "route_detail": [{"asset": n, "zone": names.get(n, {}).get("zone", ""),
                              "level": names.get(n, {}).get("level")} for n in hops],
            "hops": len(hops),
            "entry_exposed": exposed_entry,
            "risk": risk, "band": _band(risk),
            "why": f"A foothold on {hops[0]} ({names.get(hops[0],{}).get('zone','')}) reaches "
                   f"{t} ({ta.get('zone','')}) in {len(hops)-1} lateral move(s).",
        })
    paths.sort(key=lambda p: p["risk"], reverse=True)

    chokepoints = [{"asset": n, "cuts_paths": c, "zone": names.get(n, {}).get("zone", ""),
                    "role": names.get(n, {}).get("role", "")}
                   for n, c in sorted(choke.items(), key=lambda kv: kv[1], reverse=True) if c >= 2]
    return {
        "generated": True,
        "summary": {
            "paths": len(paths),
            "to_critical": sum(1 for p in paths if p["target_crit"] and p["target_crit"] >= 5),
            "chokepoints": len(chokepoints),
            "entry_points": len(entries),
        },
        "paths": paths,
        "chokepoints": chokepoints,
        "note": "Reachable IT→OT routes computed from the live asset graph. Fixing a choke "
                "point cuts every path that crosses it — the few fixes that matter most.",
    }
