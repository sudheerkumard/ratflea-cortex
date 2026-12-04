# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Threat-intelligence automation — turn indicators and adversary knowledge into
detections that fire and a coverage number a board can track.

What this module does:
  * IoC matching — match events/alerts against indicators (ip/domain/host/cve/hash)
    from config and from runtime feeds, attaching context + actor attribution.
  * Attribution — map a detection's ATT&CK-for-ICS techniques to tracked
    industrial adversaries (BAUXITE, VOLTZITE, ELECTRUM, XENOTIME, ...).
  * Threat-informed coverage — for the active sector's adversaries, how much of
    their known technique set the live rule base actually detects.
  * Feed automation — a scheduler records refreshes of the configured feeds
    (CISA KEV, MITRE ATT&CK ICS, MISP, Dragos WorldView). Refresh is a no-network
    no-op by default (air-gapped-safe); a feed loader can be wired per deployment.

All grounded in config (data.INTEL) and the rule base (data.RULES / data.TECH).
"""
from __future__ import annotations

import threading
from datetime import datetime, timezone

from . import data

_LOCK = threading.RLock()
STATS = {"running": False, "cycles": 0, "last_refresh": None, "feeds": {}}
_thread = None
_stop = threading.Event()
_RUNTIME: list = []          # indicators loaded at runtime from STIX/TAXII/MISP feeds


def _intel() -> dict:
    return getattr(data, "INTEL", {}) or {}


def indicators() -> list:
    """Config (seed) indicators plus any loaded at runtime from live feeds."""
    return (_intel().get("indicators", []) or []) + _RUNTIME


def ingest_indicators(inds: list) -> int:
    """Merge feed-loaded indicators into the runtime set (dedup by type+value). Returns added."""
    have = {(i.get("type"), i.get("value")) for i in indicators()}
    added = 0
    with _LOCK:
        for ind in inds or []:
            key = (ind.get("type"), ind.get("value"))
            if key in have:
                continue
            have.add(key)
            _RUNTIME.append(ind)
            added += 1
    return added


def load_feed(feed, content=None) -> dict:
    """Load a feed (by dict or by configured name) via the feeds module, merging its
    indicators into the runtime set and recording the result in the scheduler stats."""
    from . import feeds as F
    if isinstance(feed, str):
        feed = next((f for f in feeds() if f.get("name") == feed), {"name": feed, "type": feed})
    res = F.load_feed(feed, content=content)
    added = ingest_indicators(res.pop("indicators", []) if res.get("status") == "loaded" else [])
    res["added"] = added
    with _LOCK:
        STATS["feeds"][feed.get("name", res.get("type", "feed"))] = {
            "type": res.get("type"), "status": res.get("status"),
            "loaded": res.get("loaded", 0), "added": added,
            "last_refresh": res.get("at", datetime.now(timezone.utc).isoformat()),
            "indicators": len(indicators())}
    return res


def actors() -> dict:
    return _intel().get("actors", {}) or {}


def feeds() -> list:
    return _intel().get("feeds", []) or []


# --------------------------------------------------------------------------- matching
def _haystack(event: dict) -> str:
    f = event.get("f", {}) or {}
    return " ".join([event.get("raw", "")] + [str(v) for v in f.values()]).lower()


def match_text(text: str) -> list:
    """Return indicators whose value appears in `text`."""
    t = (text or "").lower()
    hits = []
    for ind in indicators():
        val = str(ind.get("value", "")).lower()
        if val and val in t:
            hits.append(ind)
    return hits


def match_event(event: dict) -> list:
    return match_text(_haystack(event))


def attribution(alerts: list) -> list:
    """Map alert techniques to tracked actors; return actors ranked by overlap."""
    seen: dict = {}
    for a in alerts:
        techs = a.get("tech") or (a.get("rule") or {}).get("tech") or []
        for tid in techs:
            for name, meta in actors().items():
                if tid in (meta.get("techniques") or []):
                    seen.setdefault(name, set()).add(tid)
    out = [{"actor": n, "techniques": sorted(ts),
            "aka": actors().get(n, {}).get("aka", []),
            "sectors": actors().get(n, {}).get("sectors", [])}
           for n, ts in seen.items()]
    out.sort(key=lambda x: -len(x["techniques"]))
    return out


# --------------------------------------------------------------------------- coverage
def _ics_techniques_in_rules() -> set:
    out = set()
    for r in data.RULES:
        for tid in r.get("tech", []):
            td = data.TECH.get(tid)
            if td and td[1] == "ics":
                out.add(tid)
    return out


def _active_sector() -> str:
    s = next((s for s in data.SECTORS if s.get("active")), None)
    return (s or {}).get("key", "")


def coverage() -> dict:
    """ATT&CK-for-ICS coverage + threat-informed coverage for the active sector."""
    ics_total = {tid for tid, td in data.TECH.items() if td[1] == "ics"}
    covered = _ics_techniques_in_rules()
    sector = _active_sector()
    # adversaries relevant to the active sector
    adv_techs: set = set()
    adv_names = []
    for name, meta in actors().items():
        if not sector or sector in (meta.get("sectors") or []):
            adv_names.append(name)
            adv_techs |= set(meta.get("techniques") or [])
    adv_covered = adv_techs & covered
    def pct(a, b):
        return round(len(a) / len(b) * 100) if b else 0
    return {
        "attack_ics": {"covered": len(covered), "total": len(ics_total),
                       "pct": pct(covered, ics_total)},
        "threat_informed": {"sector": sector, "adversaries": sorted(adv_names),
                            "techniques_total": len(adv_techs),
                            "techniques_covered": len(adv_covered),
                            "pct": pct(adv_covered, adv_techs),
                            "gaps": sorted(adv_techs - covered)},
    }


def enrich(result: dict) -> dict:
    """Produce an intel enrichment report for the current analysis."""
    alerts = result.get("alerts", [])
    events = result.get("events", [])
    ind_hits: dict = {}
    for e in events:
        for ind in match_event(e):
            key = ind["value"]
            rec = ind_hits.setdefault(key, {**ind, "count": 0})
            rec["count"] += 1
    return {
        "indicator_hits": sorted(ind_hits.values(), key=lambda x: -x["count"]),
        "attribution": attribution(alerts),
        "coverage": coverage(),
    }


def snapshot(result: dict | None = None) -> dict:
    s = {
        "indicators": len(indicators()),
        "actors": len(actors()),
        "feeds": feeds(),
        "coverage": coverage(),
        "scheduler": STATS,
    }
    if result is not None:
        s["enrichment"] = enrich(result)
    return s


# --------------------------------------------------------------------------- scheduler
def refresh_once() -> dict:
    """One feed-refresh cycle. For STIX/TAXII/MISP feeds the loaders run (fetching a
    real URL when outbound is allowed, otherwise awaiting a pushed export —
    air-gapped-safe); other feed types are recorded. New indicators merge into the
    runtime set and start matching immediately."""
    from . import feeds as F
    now = datetime.now(timezone.utc).isoformat()
    added = 0
    for fd in feeds():
        if (fd.get("type") or "").lower() in F.SUPPORTED:
            added += load_feed(fd).get("added", 0)
        else:
            with _LOCK:
                STATS["feeds"][fd.get("name", "feed")] = {
                    "type": fd.get("type"), "status": "recorded", "last_refresh": now,
                    "indicators": len(indicators())}
    with _LOCK:
        STATS["cycles"] += 1
        STATS["last_refresh"] = now
    return {"refreshed": len(feeds()), "added": added, "at": now}


def _loop(interval: float):
    refresh_once()
    while not _stop.wait(interval):
        refresh_once()


def start(interval: float = 3600.0):
    global _thread
    with _LOCK:
        if STATS["running"]:
            return
        _stop.clear()
        _thread = threading.Thread(target=_loop, args=(interval,), daemon=True)
        _thread.start()
        STATS["running"] = True


def stop():
    _stop.set()
    STATS["running"] = False
