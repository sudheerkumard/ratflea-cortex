# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — SIEM event index (retained, searchable, multi-tenant).

This is the SOC operator loop made real. The analysis store only ever kept the
*latest* run; a SIEM has to **retain** what it saw and let an analyst **search across
time** — scoped to a tenant/site, which is exactly what an MSSP running many customers
needs. Every ingested event and every detection is appended here with a tenant/site
tag and indexed; `search()` runs a real field + time query over the whole history.

In-memory rolling index by default (cap via NERVE_SIEM_MAX); in production the same
interface backs onto OpenSearch. No network calls here.
"""
from __future__ import annotations
import os
import time
from collections import deque, defaultdict
from typing import Any

_MAX = int(os.environ.get("NERVE_SIEM_MAX", "100000"))
_HIST: deque = deque(maxlen=_MAX)
_SOURCES: dict = defaultdict(lambda: {"count": 0, "last_seen": None, "tenant": "", "site": ""})

_TIME_UNITS = {"m": 60, "h": 3600, "d": 86400}


def _epoch(ts) -> float:
    if isinstance(ts, (int, float)):
        return float(ts)
    try:
        from datetime import datetime
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except Exception:
        return time.time()


def record(events: list, alerts: list, tenant: str = "default", site: str = "", source: str = "") -> int:
    """Append telemetry events and detections to the searchable history, tenant-tagged."""
    n = 0
    now = time.time()
    for e in (events or []):
        f = e.get("f", {}) or {}
        _HIST.append({
            "kind": "event", "tenant": tenant, "site": site or tenant,
            "ts": e.get("ts"), "t": _epoch(e.get("t") or e.get("ts") or now),
            "source": e.get("source", source), "domain": e.get("domain", ""),
            "proto": (f.get("proto") or f.get("protocol") or e.get("source") or "").lower(),
            "host": e.get("host") or f.get("target") or "",
            "src": f.get("src") or f.get("src_ip") or "",
            "dst": f.get("dst") or f.get("asset") or f.get("target") or "",
            "user": e.get("user") or f.get("user") or "",
            "summary": e.get("summary", ""), "severity": "info",
            "raw": e.get("raw", ""), "id": e.get("id", ""),
        })
        n += 1
    for a in (alerts or []):
        rule = a.get("rule", {}) or {}
        _HIST.append({
            "kind": "alert", "tenant": tenant, "site": site or tenant,
            "ts": a.get("t"), "t": _epoch(a.get("t") or now),
            "source": "detection", "domain": rule.get("domain", ""),
            "proto": "", "host": "", "src": "", "dst": "",
            "user": "", "summary": rule.get("name", "detection"),
            "severity": (rule.get("severity") or rule.get("sev") or "Medium").lower(),
            "engine": rule.get("engine", ""), "tech": rule.get("tech", []),
            "rule_id": rule.get("id", ""), "ents": a.get("ents", []),
            "raw": a.get("detail", ""), "id": a.get("id", ""),
            "score": a.get("score", 0),
        })
        n += 1
    key = f"{tenant}/{source or 'sensor'}"
    s = _SOURCES[key]
    s.update({"count": s["count"] + n, "last_seen": now, "tenant": tenant, "site": site or tenant,
              "source": source or "sensor"})
    return n


def _parse(q: str):
    """Split a query into field predicates, free terms and a time window."""
    preds, free, since = [], [], None
    for tok in (q or "").split():
        if tok.startswith("last="):
            v = tok[5:]
            try:
                since = time.time() - int(v[:-1]) * _TIME_UNITS.get(v[-1], 3600)
            except Exception:
                since = None
            continue
        op = next((o for o in ("!=", ">=", "<=", "~", ">", "<", "=") if o in tok), None)
        if op:
            k, v = tok.split(op, 1)
            preds.append((k.strip().lower(), op, v.strip().lower()))
        else:
            free.append(tok.lower())
    return preds, free, since


def _match(row: dict, preds, free) -> bool:
    for k, op, v in preds:
        cell = str(row.get(k, "")).lower()
        if isinstance(row.get(k), (list,)):
            cell = " ".join(str(x).lower() for x in row.get(k))
        if op in ("=", "~"):
            if v not in cell:
                return False
        elif op == "!=":
            if v in cell:
                return False
        elif op in (">", "<", ">=", "<="):
            try:
                a, b = float(row.get(k, 0) or 0), float(v)
            except (TypeError, ValueError):
                return False
            if op == ">" and not a > b: return False
            if op == "<" and not a < b: return False
            if op == ">=" and not a >= b: return False
            if op == "<=" and not a <= b: return False
    if free:
        blob = " ".join(str(row.get(x, "")) for x in
                        ("summary", "raw", "host", "src", "dst", "user", "proto", "source")).lower()
        for term in free:
            if term not in blob:
                return False
    return True


def search(q: str = "", tenant: str | None = None, since: float | None = None, limit: int = 200) -> dict:
    preds, free, qsince = _parse(q)
    since = qsince or since
    # tenant can come from the query (tenant=/site=) or the scope arg
    tscope = next((v for k, o, v in preds if k in ("tenant", "site")), None) or (tenant or "").lower()
    hits, scanned, sev = [], 0, defaultdict(int)
    for row in reversed(_HIST):                 # newest first
        scanned += 1
        if tscope and tscope not in ("", "all") and tscope not in (str(row.get("tenant", "")).lower(),
                                                                    str(row.get("site", "")).lower()):
            continue
        if since and row.get("t", 0) < since:
            continue
        if not _match(row, [p for p in preds if p[0] not in ("tenant", "site")], free):
            continue
        sev[row.get("severity", "info")] += 1
        if len(hits) < limit:
            hits.append(row)
    return {"query": q, "tenant": tscope or "all", "total": len(hits) + 0,
            "matched": sum(sev.values()), "scanned": len(_HIST),
            "by_severity": dict(sev), "results": hits}


def tenants() -> list:
    agg: dict = defaultdict(lambda: {"events": 0, "sites": set(), "last_seen": None})
    for row in _HIST:
        t = row.get("tenant", "default")
        a = agg[t]
        a["events"] += 1
        a["sites"].add(row.get("site", t))
        a["last_seen"] = max(a["last_seen"] or 0, row.get("t", 0))
    return [{"tenant": t, "events": a["events"], "sites": sorted(a["sites"]),
             "last_seen": a["last_seen"]} for t, a in sorted(agg.items())]


def sources() -> list:
    return [{"source": k.split("/", 1)[-1], "tenant": v["tenant"], "site": v.get("site", ""),
             "events": v["count"], "last_seen": v["last_seen"]}
            for k, v in sorted(_SOURCES.items())]


def stats() -> dict:
    ts = [r.get("t", 0) for r in _HIST if r.get("t")]
    return {"indexed": len(_HIST), "capacity": _MAX,
            "tenants": len({r.get("tenant") for r in _HIST}),
            "events": sum(1 for r in _HIST if r.get("kind") == "event"),
            "alerts": sum(1 for r in _HIST if r.get("kind") == "alert"),
            "earliest": min(ts) if ts else None, "latest": max(ts) if ts else None}


def clear():
    _HIST.clear()
    _SOURCES.clear()
