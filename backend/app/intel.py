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

import re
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


# vendor synonyms so an advisory about "Allen-Bradley" matches a "Rockwell" asset, etc.
_VENDOR_SYN = {
    "rockwell": ("rockwell", "allen-bradley", "allen bradley", "1756", "logix", "controllogix"),
    "schneider": ("schneider", "telemecanique", "modicon"),
    "siemens": ("siemens", "simatic", "s7"),
    "mitsubishi": ("mitsubishi", "melsec"),
    "omron": ("omron", "fins", "sysmac"),
    "ge": ("ge", "general electric", "ge fanuc"),
    "honeywell": ("honeywell",), "emerson": ("emerson", "deltav"),
    "yokogawa": ("yokogawa", "centum"), "abb": ("abb",),
    "beckhoff": ("beckhoff", "twincat"), "moxa": ("moxa",),
    "wonderware": ("wonderware", "aveva"), "microsoft": ("microsoft", "windows"),
    "triconex": ("triconex", "tricon", "trident"),
}


def _wb(term: str, text: str) -> bool:
    """Whole-word match — avoids 'ge' hitting 'edGEline' / 'tarGEting'."""
    return bool(term) and re.search(r"\b" + re.escape(term) + r"\b", text) is not None


def _vendor_terms(vendor: str) -> tuple:
    v = (vendor or "").lower()
    first = v.split()[0] if v else ""
    for key, syns in _VENDOR_SYN.items():
        if _wb(key, v) or any(_wb(s, v) for s in syns):
            return tuple({key, first, *syns})
    return (first,) if len(first) >= 3 else ()


def _match_strength(adv: dict, asset: dict):
    """Return (strength, term) where strength is 'product' (precise) or 'vendor' (brand-level),
    or None. Matched against the advisory's context/vendor/product — never the CVE id, so a
    firmware year can't collide with the CVE number."""
    ctx = f"{adv.get('context','')} {adv.get('vendor','')} {adv.get('product','')}".lower()
    brand = set(_vendor_terms(asset.get("vendor", "")))
    # product/model tokens (precise): from the model/fw field AND the vendor string, which often
    # carries the model (e.g. "Siemens S7-1500"). A model token carries a digit (s7-1500, m580),
    # so it can't collide with a plain vendor name, and pure-digit years are excluded.
    prod_src = f"{asset.get('fw') or asset.get('model') or ''} {asset.get('vendor','')}".lower()
    for t in re.findall(r"[a-z0-9][a-z0-9\-/]{2,}", prod_src):
        if re.search(r"[a-z]", t) and re.search(r"\d", t) and t not in brand and _wb(t, ctx):
            return ("product", t)
    # vendor / brand-level (less precise)
    for t in brand:
        if len(t) >= 2 and _wb(t, ctx):
            return ("vendor", t)
    return None


def _adv_priority(max_crit: int, exposed: int, kev: bool, conf: str) -> tuple:
    score = min(100, max_crit * 14 + (25 if kev else 0) + (12 if exposed else 0)
                + {"high": 8, "medium": 4}.get((conf or "").lower(), 0))
    band = ("Critical" if score >= 75 else "High" if score >= 55
            else "Elevated" if score >= 35 else "Informational")
    return score, band


def asset_advisories(result=None) -> dict:
    """The honest TI differentiator: turn open intel (CISA KEV, ICS/vendor advisories) into
    risk specific to the customer's *own* discovered assets, ranked by criticality + exposure.

    No original research is claimed — this correlates curated open indicators against the
    vendor/product/firmware the sensor actually observed, so an analyst sees 'CVE-X affects
    your 3 Siemens PLCs, 2 internet-exposed' instead of a generic feed.
    """
    from . import inventory
    inv = inventory.current(result)
    advs = [i for i in indicators() if i.get("type") in ("cve", "advisory")]
    out = []
    for adv in advs:
        hits = []
        for a in inv:
            if not a.get("vendor"):
                continue
            ms = _match_strength(adv, a)
            if ms:
                hits.append((a, ms[0], ms[1]))
        if not hits:
            continue
        max_crit = max((int(a.get("crit", 0) or 0) for a, _, _ in hits), default=0)
        exposed = sum(1 for a, _, _ in hits if a.get("exposed"))
        kev = "kev" in f"{adv.get('context','')} {adv.get('value','')}".lower() or bool(adv.get("kev"))
        precise = any(s == "product" for _, s, _ in hits)
        score, band = _adv_priority(max_crit, exposed, kev, adv.get("confidence", ""))
        if not precise:
            score = max(0, score - 12)      # brand-level match only: lower confidence, rank below precise
            band = ("Critical" if score >= 75 else "High" if score >= 55
                    else "Elevated" if score >= 35 else "Informational")
        out.append({
            "id": adv.get("value", ""), "context": adv.get("context", ""),
            "actor": adv.get("actor", ""), "kev": kev, "confidence": adv.get("confidence", ""),
            "match_quality": "confirmed (product)" if precise else "same-vendor — verify",
            "priority": score, "band": band, "max_crit": max_crit, "exposed": exposed,
            "asset_count": len(hits),
            "assets": [{"name": a.get("name"), "vendor": a.get("vendor"),
                        "device_type": a.get("device_type", ""), "zone": a.get("zone"),
                        "crit": a.get("crit"), "exposed": bool(a.get("exposed")),
                        "match": strength, "matched_on": term} for a, strength, term in hits[:25]],
        })
    out.sort(key=lambda x: x["priority"], reverse=True)
    return {
        "advisories": out,
        "summary": {
            "matched": len(out),
            "assets_affected": len({a["name"] for adv in out for a in adv["assets"]}),
            "exposed_affected": sum(1 for adv in out if adv["exposed"]),
            "critical": sum(1 for adv in out if adv["band"] == "Critical"),
            "kev": sum(1 for adv in out if adv["kev"]),
            "confirmed": sum(1 for adv in out if adv["match_quality"].startswith("confirmed")),
            "note": "curated open-source intel (CISA KEV, MITRE ATT&CK-ICS, vendor advisories) "
                    "correlated to your discovered assets — no original-research claim",
        },
    }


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
