# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — SIEM event index (retained, searchable, multi-tenant).

This is the SOC operator loop made real. The analysis store only ever kept the
*latest* run; a SIEM has to **retain** what it saw and let an analyst **search across
time** — scoped to a tenant/site, which is exactly what an MSSP running many customers
needs. Every ingested event and every detection is appended here with a tenant/site
tag and indexed; `search()` runs a real field + time query over the whole history.

Two interchangeable backends behind one interface
(`record / search / tenants / sources / stats / clear`):

* **in-memory** (default) — a rolling deque, cap via `NERVE_SIEM_MAX`. Zero
  dependencies, instant, but bounded and lost on restart. Fine for a single
  analyst, a demo, or a site sensor with modest volume.
* **OpenSearch** (set `OPENSEARCH_URL`, e.g. ``https://opensearch:9200``) — the
  same records are indexed into ``<NERVE_SIEM_INDEX>`` (default ``ratflea-siem``)
  so the history **holds real volume and survives restarts**, and search/aggregation
  run in the cluster. The in-memory backend is used as the fallback whenever the
  URL is unset.

The query grammar is identical for both backends:
``field=value`` / ``!=`` / ``~`` (contains) / ``>`` ``<`` ``>=`` ``<=`` (numeric),
``last=24h|7d|30m`` for the time window, ``tenant=`` / ``site=`` to scope, and bare
words as full-text terms (ANDed).
"""
from __future__ import annotations
import os
import time
from collections import deque, defaultdict
from typing import Any

_MAX = int(os.environ.get("NERVE_SIEM_MAX", "100000"))
_INDEX = os.environ.get("NERVE_SIEM_INDEX", "ratflea-siem")
_TIME_UNITS = {"m": 60, "h": 3600, "d": 86400}

# Fields treated as exact/keyword (substring match via contains, numeric via range).
_FREE_FIELDS = ("summary", "raw", "host", "src", "dst", "user", "proto", "source")


# --------------------------------------------------------------------------- helpers
def _epoch(ts) -> float:
    if isinstance(ts, (int, float)):
        return float(ts)
    try:
        from datetime import datetime
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except Exception:
        return time.time()


def _event_row(e: dict, tenant: str, site: str, source: str, now: float) -> dict:
    f = e.get("f", {}) or {}
    row = {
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
    }
    return row


def _alert_row(a: dict, tenant: str, site: str, now: float) -> dict:
    rule = a.get("rule", {}) or {}
    return {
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
    }


def _rows(events: list, alerts: list, tenant: str, site: str, source: str) -> list:
    now = time.time()
    out = [_event_row(e, tenant, site, source, now) for e in (events or [])]
    out += [_alert_row(a, tenant, site, now) for a in (alerts or [])]
    return out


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


def _scope_of(preds, tenant):
    return next((v for k, o, v in preds if k in ("tenant", "site")), None) or (tenant or "").lower()


# --------------------------------------------------------------------------- in-memory backend
class _MemBackend:
    kind = "memory"

    def __init__(self):
        self._hist: deque = deque(maxlen=_MAX)
        self._sources: dict = defaultdict(
            lambda: {"count": 0, "last_seen": None, "tenant": "", "site": ""})

    def record(self, events, alerts, tenant, site, source):
        rows = _rows(events, alerts, tenant, site, source)
        self._hist.extend(rows)
        key = f"{tenant}/{source or 'sensor'}"
        s = self._sources[key]
        s.update({"count": s["count"] + len(rows), "last_seen": time.time(),
                  "tenant": tenant, "site": site or tenant, "source": source or "sensor"})
        return len(rows)

    @staticmethod
    def _match(row, preds, free) -> bool:
        for k, op, v in preds:
            raw = row.get(k, "")
            cell = " ".join(str(x).lower() for x in raw) if isinstance(raw, list) else str(raw).lower()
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
            blob = " ".join(str(row.get(x, "")) for x in _FREE_FIELDS).lower()
            for term in free:
                if term not in blob:
                    return False
        return True

    def search(self, q, tenant, since, limit):
        preds, free, qsince = _parse(q)
        since = qsince or since
        tscope = _scope_of(preds, tenant)
        field_preds = [p for p in preds if p[0] not in ("tenant", "site")]
        hits, sev = [], defaultdict(int)
        for row in reversed(self._hist):               # newest first
            if tscope and tscope not in ("", "all") and tscope not in (
                    str(row.get("tenant", "")).lower(), str(row.get("site", "")).lower()):
                continue
            if since and row.get("t", 0) < since:
                continue
            if not self._match(row, field_preds, free):
                continue
            sev[row.get("severity", "info")] += 1
            if len(hits) < limit:
                hits.append(row)
        return {"query": q, "tenant": tscope or "all", "backend": self.kind,
                "total": len(hits), "matched": sum(sev.values()), "scanned": len(self._hist),
                "by_severity": dict(sev), "results": hits}

    def tenants(self):
        agg: dict = defaultdict(lambda: {"events": 0, "sites": set(), "last_seen": None})
        for row in self._hist:
            t = row.get("tenant", "default")
            a = agg[t]
            a["events"] += 1
            a["sites"].add(row.get("site", t))
            a["last_seen"] = max(a["last_seen"] or 0, row.get("t", 0))
        return [{"tenant": t, "events": a["events"], "sites": sorted(a["sites"]),
                 "last_seen": a["last_seen"]} for t, a in sorted(agg.items())]

    def sources(self):
        return [{"source": k.split("/", 1)[-1], "tenant": v["tenant"], "site": v.get("site", ""),
                 "events": v["count"], "last_seen": v["last_seen"]}
                for k, v in sorted(self._sources.items())]

    def stats(self):
        ts = [r.get("t", 0) for r in self._hist if r.get("t")]
        return {"indexed": len(self._hist), "capacity": _MAX, "backend": self.kind,
                "tenants": len({r.get("tenant") for r in self._hist}),
                "events": sum(1 for r in self._hist if r.get("kind") == "event"),
                "alerts": sum(1 for r in self._hist if r.get("kind") == "alert"),
                "earliest": min(ts) if ts else None, "latest": max(ts) if ts else None}

    def clear(self):
        self._hist.clear()
        self._sources.clear()


# --------------------------------------------------------------------------- opensearch backend
_OS_MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"properties": {
        "kind": {"type": "keyword"}, "tenant": {"type": "keyword"}, "site": {"type": "keyword"},
        "source": {"type": "keyword"}, "domain": {"type": "keyword"}, "proto": {"type": "keyword"},
        "host": {"type": "keyword"}, "src": {"type": "keyword"}, "dst": {"type": "keyword"},
        "user": {"type": "keyword"}, "severity": {"type": "keyword"},
        "engine": {"type": "keyword"}, "rule_id": {"type": "keyword"}, "id": {"type": "keyword"},
        "tech": {"type": "keyword"}, "ents": {"type": "keyword"},
        "summary": {"type": "text"}, "raw": {"type": "text"}, "blob": {"type": "text"},
        "ts": {"type": "keyword"},
        "t": {"type": "double"}, "score": {"type": "double"},
    }},
}


class _OSBackend:
    """OpenSearch-backed index. Same interface as _MemBackend; survives restarts."""
    kind = "opensearch"

    def __init__(self, url: str, index: str = _INDEX):
        from opensearchpy import OpenSearch
        self.index = index
        self.client = OpenSearch(hosts=[url], http_compress=True, timeout=10,
                                 max_retries=2, retry_on_timeout=True)
        if not self.client.indices.exists(index):
            self.client.indices.create(index, body=_OS_MAPPING, ignore=400)

    def ready(self) -> bool:
        try:
            return bool(self.client.ping())
        except Exception:
            return False

    def record(self, events, alerts, tenant, site, source):
        from opensearchpy.helpers import bulk
        rows = _rows(events, alerts, tenant, site, source)
        if not rows:
            return 0
        actions = []
        for r in rows:
            r["blob"] = " ".join(str(r.get(x, "")) for x in _FREE_FIELDS)
            actions.append({"_index": self.index, "_source": r})
        bulk(self.client, actions)
        self.client.indices.refresh(index=self.index)
        return len(rows)

    # ---- query translation: parsed predicates -> OpenSearch bool query ----
    @staticmethod
    def _build_query(preds, free, since, tscope) -> dict:
        must, must_not = [], []
        field_preds = [p for p in preds if p[0] not in ("tenant", "site")]
        for k, op, v in field_preds:
            if op in ("=", "~"):
                must.append({"wildcard": {k: {"value": f"*{v}*", "case_insensitive": True}}})
            elif op == "!=":
                must_not.append({"wildcard": {k: {"value": f"*{v}*", "case_insensitive": True}}})
            elif op in (">", "<", ">=", "<="):
                rng = {">": "gt", "<": "lt", ">=": "gte", "<=": "lte"}[op]
                try:
                    val: Any = float(v)
                except ValueError:
                    val = v
                must.append({"range": {k: {rng: val}}})
        for term in free:
            must.append({"multi_match": {"query": term, "fields": ["blob", "summary", "raw"],
                                         "operator": "and"}})
        if since:
            must.append({"range": {"t": {"gte": since}}})
        if tscope and tscope not in ("", "all"):
            must.append({"bool": {"should": [{"term": {"tenant": tscope}},
                                             {"term": {"site": tscope}}],
                                  "minimum_should_match": 1}})
        if not must and not must_not:
            return {"match_all": {}}
        return {"bool": {"must": must, "must_not": must_not}}

    def search(self, q, tenant, since, limit):
        preds, free, qsince = _parse(q)
        since = qsince or since
        tscope = _scope_of(preds, tenant)
        query = self._build_query(preds, free, since, tscope)
        body = {"query": query, "sort": [{"t": "desc"}],
                "aggs": {"by_sev": {"terms": {"field": "severity", "size": 20}}}}
        r = self.client.search(index=self.index, body=body, size=limit, track_total_hits=True)
        hits = [h["_source"] for h in r.get("hits", {}).get("hits", [])]
        sev = {b["key"]: b["doc_count"]
               for b in r.get("aggregations", {}).get("by_sev", {}).get("buckets", [])}
        total = r.get("hits", {}).get("total", {})
        matched = total.get("value", len(hits)) if isinstance(total, dict) else total
        return {"query": q, "tenant": tscope or "all", "backend": self.kind,
                "total": len(hits), "matched": matched, "scanned": self._count(),
                "by_severity": sev, "results": hits}

    def _count(self) -> int:
        try:
            return self.client.count(index=self.index)["count"]
        except Exception:
            return 0

    def tenants(self):
        body = {"size": 0, "aggs": {"tenants": {"terms": {"field": "tenant", "size": 1000},
                "aggs": {"sites": {"terms": {"field": "site", "size": 1000}},
                         "last": {"max": {"field": "t"}}}}}}
        r = self.client.search(index=self.index, body=body)
        out = []
        for b in r.get("aggregations", {}).get("tenants", {}).get("buckets", []):
            sites = sorted(s["key"] for s in b.get("sites", {}).get("buckets", []))
            out.append({"tenant": b["key"], "events": b["doc_count"], "sites": sites,
                        "last_seen": b.get("last", {}).get("value")})
        return out

    def sources(self):
        body = {"size": 0, "aggs": {"src": {"composite": {"size": 1000, "sources": [
                {"tenant": {"terms": {"field": "tenant"}}},
                {"source": {"terms": {"field": "source"}}}]},
                "aggs": {"last": {"max": {"field": "t"}}}}}}
        r = self.client.search(index=self.index, body=body)
        out = []
        for b in r.get("aggregations", {}).get("src", {}).get("buckets", []):
            k = b["key"]
            out.append({"source": k.get("source", ""), "tenant": k.get("tenant", ""),
                        "site": "", "events": b["doc_count"],
                        "last_seen": b.get("last", {}).get("value")})
        return out

    def stats(self):
        body = {"size": 0, "aggs": {
            "tenants": {"cardinality": {"field": "tenant"}},
            "kinds": {"terms": {"field": "kind", "size": 5}},
            "earliest": {"min": {"field": "t"}}, "latest": {"max": {"field": "t"}}}}
        r = self.client.search(index=self.index, body=body)
        agg = r.get("aggregations", {})
        kinds = {b["key"]: b["doc_count"] for b in agg.get("kinds", {}).get("buckets", [])}
        return {"indexed": self._count(), "capacity": None, "backend": self.kind,
                "tenants": int(agg.get("tenants", {}).get("value", 0)),
                "events": kinds.get("event", 0), "alerts": kinds.get("alert", 0),
                "earliest": agg.get("earliest", {}).get("value"),
                "latest": agg.get("latest", {}).get("value")}

    def clear(self):
        try:
            self.client.delete_by_query(index=self.index, body={"query": {"match_all": {}}},
                                        refresh=True, conflicts="proceed")
        except Exception:
            pass


# --------------------------------------------------------------------------- backend selection
def _make_backend():
    url = os.environ.get("OPENSEARCH_URL")
    if url:
        try:
            be = _OSBackend(url)
            if be.ready():
                return be
            print(f"[siem] OPENSEARCH_URL set but cluster not reachable ({url}); "
                  "using in-memory index as fallback", flush=True)
        except Exception as exc:  # import missing or connect error
            print(f"[siem] OpenSearch backend unavailable ({exc!r}); "
                  "using in-memory index as fallback", flush=True)
    return _MemBackend()


_B = _make_backend()


def backend() -> str:
    return _B.kind


# --------------------------------------------------------------------------- module API (unchanged)
def record(events: list, alerts: list, tenant: str = "default", site: str = "", source: str = "") -> int:
    """Append telemetry events and detections to the searchable history, tenant-tagged."""
    return _B.record(events, alerts, tenant, site, source)


def search(q: str = "", tenant: str | None = None, since: float | None = None, limit: int = 200) -> dict:
    return _B.search(q, tenant, since, limit)


def tenants() -> list:
    return _B.tenants()


def sources() -> list:
    return _B.sources()


def stats() -> dict:
    return _B.stats()


def clear():
    _B.clear()
