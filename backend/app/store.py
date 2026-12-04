# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Persistence layer — the production data tier.

Three interchangeable backends, selected by config (`storage:` block) or env:
  - memory      : in-process (default; demo/PoC, nothing persisted)
  - sql         : SQLAlchemy -> PostgreSQL in production (DATABASE_URL),
                  SQLite for dev/test. Durable, queryable.
  - opensearch  : OpenSearch/Elasticsearch search tier (OPENSEARCH_URL).

Selection is resilient: if the chosen backend's driver or server is unavailable
the platform logs a warning and falls back to memory, so a deployment never
hard-fails on storage. The engine, API and console are identical across backends.

Persisted objects: analysis snapshots (events, alerts, incidents per run) and a
tamper-evident-style append-only audit trail.
"""
from __future__ import annotations

import json
import logging
import os
import uuid
from datetime import datetime, timezone

from . import nerve_config

log = logging.getLogger("nerve.store")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------------------------------- base
class Store:
    kind = "base"

    def ready(self) -> bool:
        return True

    def info(self) -> dict:
        return {"backend": self.kind, "ready": self.ready()}

    def save_analysis(self, scenario: str, snapshot: dict) -> str:  # returns run_id
        raise NotImplementedError

    def counts(self) -> dict:
        raise NotImplementedError

    def recent_incidents(self, limit: int = 50) -> list:
        raise NotImplementedError

    def recent_alerts(self, limit: int = 200) -> list:
        raise NotImplementedError

    def search_events(self, q: str, limit: int = 200) -> list:
        raise NotImplementedError

    def append_audit(self, actor: str, action: str, detail: str = "") -> dict:
        raise NotImplementedError

    def audit(self, limit: int = 100) -> list:
        raise NotImplementedError

    def list_runs(self, limit: int = 200) -> list:
        """Return recent run manifests ({run_id, scenario, created_at}). Best-effort."""
        return []

    def prune_runs(self, keep_ids: list) -> int:
        """Drop hot-tier runs NOT in keep_ids (used by the tiered rollover). No-op by default."""
        return 0


# --------------------------------------------------------------------------- memory
class MemoryStore(Store):
    kind = "memory"

    def __init__(self):
        self._latest = {"scenario": None, "incidents": [], "alerts": [], "events": []}
        self._audit: list = []

    def save_analysis(self, scenario, snapshot):
        run_id = uuid.uuid4().hex[:12]
        self._latest = {"run_id": run_id, "scenario": scenario,
                        "incidents": snapshot.get("incidents", []),
                        "alerts": snapshot.get("alerts", []),
                        "events": snapshot.get("events", [])}
        return run_id

    def counts(self):
        return {"incidents": len(self._latest["incidents"]),
                "alerts": len(self._latest["alerts"]),
                "events": len(self._latest["events"]),
                "audit": len(self._audit)}

    def recent_incidents(self, limit=50):
        return self._latest["incidents"][:limit]

    def recent_alerts(self, limit=200):
        return self._latest["alerts"][:limit]

    def search_events(self, q, limit=200):
        ql = (q or "").lower()
        return [e for e in self._latest["events"]
                if ql in json.dumps(e).lower()][:limit]

    def append_audit(self, actor, action, detail=""):
        entry = {"id": uuid.uuid4().hex[:12], "at": _now(),
                 "actor": actor, "action": action, "detail": detail}
        self._audit.insert(0, entry)
        return entry

    def audit(self, limit=100):
        return self._audit[:limit]


# --------------------------------------------------------------------------- SQL
class SqlStore(Store):
    """PostgreSQL in production; SQLite for dev/test. One DSN switches between them."""
    kind = "sql"

    def __init__(self, dsn: str, keep_runs: int = 5):
        import sqlalchemy as sa
        self.sa = sa
        self.dsn = dsn
        self.keep_runs = keep_runs
        self.engine = sa.create_engine(dsn, future=True, pool_pre_ping=True)
        self.md = sa.MetaData()
        J = sa.Text
        self.t_runs = sa.Table("nerve_runs", self.md,
            sa.Column("run_id", sa.String(32), primary_key=True),
            sa.Column("scenario", sa.String(64)),
            sa.Column("created_at", sa.String(40)),
            sa.Column("seq", sa.Integer, autoincrement=True))
        self.t_inc = sa.Table("nerve_incidents", self.md,
            sa.Column("run_id", sa.String(32), index=True),
            sa.Column("id", sa.String(64)),
            sa.Column("sev", sa.String(16)),
            sa.Column("title", sa.Text),
            sa.Column("doc", J))
        self.t_alert = sa.Table("nerve_alerts", self.md,
            sa.Column("run_id", sa.String(32), index=True),
            sa.Column("aid", sa.String(64)),
            sa.Column("ts", sa.String(40)),
            sa.Column("severity", sa.String(16)),
            sa.Column("engine", sa.String(32)),
            sa.Column("rule_id", sa.String(64)),
            sa.Column("host", sa.String(128)),
            sa.Column("detail", sa.Text),
            sa.Column("doc", J))
        self.t_event = sa.Table("nerve_events", self.md,
            sa.Column("run_id", sa.String(32), index=True),
            sa.Column("ts", sa.String(40)),
            sa.Column("source", sa.String(64)),
            sa.Column("domain", sa.String(16)),
            sa.Column("host", sa.String(128)),
            sa.Column("summary", sa.Text))
        self.t_audit = sa.Table("nerve_audit", self.md,
            sa.Column("id", sa.String(32), primary_key=True),
            sa.Column("at", sa.String(40)),
            sa.Column("actor", sa.String(64)),
            sa.Column("action", sa.String(64)),
            sa.Column("detail", sa.Text),
            sa.Column("seq", sa.Integer, autoincrement=True))
        self.md.create_all(self.engine)

    def ready(self):
        try:
            with self.engine.connect() as c:
                c.execute(self.sa.text("SELECT 1"))
            return True
        except Exception:
            return False

    def info(self):
        return {"backend": self.kind, "ready": self.ready(),
                "dialect": self.engine.dialect.name}

    def _latest_run(self, conn):
        # order by created_at (populated, ISO-8601, portable) — NOT seq, which has
        # no DB sequence on a non-PK column in PostgreSQL and would be NULL.
        row = conn.execute(self.sa.select(self.t_runs.c.run_id)
                           .order_by(self.t_runs.c.created_at.desc(),
                                     self.t_runs.c.run_id.desc()).limit(1)).first()
        return row[0] if row else None

    def save_analysis(self, scenario, snapshot):
        sa = self.sa
        run_id = uuid.uuid4().hex[:12]
        with self.engine.begin() as conn:
            conn.execute(sa.insert(self.t_runs).values(
                run_id=run_id, scenario=scenario, created_at=_now()))
            inc = snapshot.get("incidents", [])
            if inc:
                conn.execute(sa.insert(self.t_inc), [
                    {"run_id": run_id, "id": i.get("id"), "sev": i.get("sev"),
                     "title": i.get("title", ""), "doc": json.dumps(i)} for i in inc])
            al = snapshot.get("alerts", [])
            if al:
                # alerts may be slim (rule_id/severity/engine) or full (nested rule) —
                # handle both so streamed and batch analyses persist identically.
                def _f(a, slim_key, *rule_keys):
                    if a.get(slim_key) is not None:
                        return a.get(slim_key)
                    r = a.get("rule") or {}
                    for k in rule_keys:
                        if r.get(k) is not None:
                            return r.get(k)
                    return None
                conn.execute(sa.insert(self.t_alert), [
                    {"run_id": run_id, "aid": _f(a, "rule_id", "id"),
                     "ts": a.get("ts") or str(a.get("t", "")),
                     "severity": _f(a, "severity", "sev"),
                     "engine": _f(a, "engine", "eng"),
                     "rule_id": _f(a, "rule_id", "id"),
                     "host": a.get("host", ""), "detail": a.get("detail", ""),
                     "doc": json.dumps(a)} for a in al])
            ev = snapshot.get("events", [])
            if ev:
                conn.execute(sa.insert(self.t_event), [
                    {"run_id": run_id, "ts": str(e.get("ts", "")), "source": e.get("source", ""),
                     "domain": e.get("domain", ""), "host": e.get("host", ""),
                     "summary": e.get("summary", "")} for e in ev])
            # prune old runs (keep newest N by created_at — never by the unsequenced seq)
            keep = [r[0] for r in conn.execute(sa.select(self.t_runs.c.run_id)
                    .order_by(self.t_runs.c.created_at.desc(),
                              self.t_runs.c.run_id.desc()).limit(self.keep_runs))]
            if keep:
                for t in (self.t_inc, self.t_alert, self.t_event):
                    conn.execute(sa.delete(t).where(t.c.run_id.notin_(keep)))
                conn.execute(sa.delete(self.t_runs).where(self.t_runs.c.run_id.notin_(keep)))
        return run_id

    def counts(self):
        sa = self.sa
        with self.engine.connect() as conn:
            rid = self._latest_run(conn)
            def n(t):
                return conn.execute(sa.select(sa.func.count()).select_from(t)
                                    .where(t.c.run_id == rid)).scalar() if rid else 0
            audit_n = conn.execute(sa.select(sa.func.count()).select_from(self.t_audit)).scalar()
            return {"incidents": n(self.t_inc), "alerts": n(self.t_alert),
                    "events": n(self.t_event), "audit": audit_n, "run_id": rid}

    def recent_incidents(self, limit=50):
        sa = self.sa
        with self.engine.connect() as conn:
            rid = self._latest_run(conn)
            if not rid:
                return []
            rows = conn.execute(sa.select(self.t_inc.c.doc)
                                .where(self.t_inc.c.run_id == rid).limit(limit))
            return [json.loads(r[0]) for r in rows]

    def recent_alerts(self, limit=200):
        sa = self.sa
        with self.engine.connect() as conn:
            rid = self._latest_run(conn)
            if not rid:
                return []
            rows = conn.execute(sa.select(self.t_alert.c.doc)
                                .where(self.t_alert.c.run_id == rid).limit(limit))
            return [json.loads(r[0]) for r in rows]

    def search_events(self, q, limit=200):
        sa = self.sa
        like = f"%{(q or '').lower()}%"
        with self.engine.connect() as conn:
            rid = self._latest_run(conn)
            if not rid:
                return []
            t = self.t_event
            rows = conn.execute(sa.select(t.c.ts, t.c.source, t.c.domain, t.c.host, t.c.summary)
                .where(t.c.run_id == rid)
                .where(sa.func.lower(t.c.summary + " " + t.c.source + " " + t.c.host).like(like))
                .limit(limit))
            return [dict(r._mapping) for r in rows]

    def append_audit(self, actor, action, detail=""):
        sa = self.sa
        entry = {"id": uuid.uuid4().hex[:12], "at": _now(),
                 "actor": actor, "action": action, "detail": detail}
        with self.engine.begin() as conn:
            conn.execute(sa.insert(self.t_audit).values(**entry))
        return entry

    def audit(self, limit=100):
        sa = self.sa
        with self.engine.connect() as conn:
            rows = conn.execute(sa.select(
                self.t_audit.c.id, self.t_audit.c.at, self.t_audit.c.actor,
                self.t_audit.c.action, self.t_audit.c.detail)
                .order_by(self.t_audit.c.at.desc(), self.t_audit.c.id.desc()).limit(limit))
            return [dict(r._mapping) for r in rows]

    def list_runs(self, limit=200):
        sa = self.sa
        with self.engine.connect() as conn:
            rows = conn.execute(sa.select(
                self.t_runs.c.run_id, self.t_runs.c.scenario, self.t_runs.c.created_at)
                .order_by(self.t_runs.c.created_at.desc(), self.t_runs.c.run_id.desc()).limit(limit))
            return [dict(r._mapping) for r in rows]

    def prune_runs(self, keep_ids):
        sa, keep = self.sa, list(keep_ids or [])
        with self.engine.begin() as conn:
            if keep:
                cond = [t.c.run_id.notin_(keep) for t in
                        (self.t_inc, self.t_alert, self.t_event, self.t_runs)]
            else:
                cond = [sa.true()] * 4
            n = conn.execute(sa.select(sa.func.count()).select_from(self.t_runs)
                             .where(cond[3])).scalar() or 0
            for t, c in zip((self.t_inc, self.t_alert, self.t_event, self.t_runs), cond):
                conn.execute(sa.delete(t).where(c))
        return int(n)


# --------------------------------------------------------------------------- opensearch
class OpenSearchStore(Store):
    """OpenSearch/Elasticsearch search tier. Requires `opensearch-py` and a reachable cluster."""
    kind = "opensearch"

    def __init__(self, url: str, prefix: str = "nerve"):
        from opensearchpy import OpenSearch  # noqa: F401  (import-guarded in make_store)
        self.prefix = prefix
        self.client = OpenSearch(hosts=[url], http_compress=True, timeout=5)
        for idx in ("incidents", "alerts", "events", "audit"):
            name = f"{prefix}-{idx}"
            if not self.client.indices.exists(name):
                self.client.indices.create(name, ignore=400)
        self._run = None

    def ready(self):
        try:
            return bool(self.client.ping())
        except Exception:
            return False

    def _bulk(self, idx, docs):
        if not docs:
            return
        from opensearchpy.helpers import bulk
        bulk(self.client, [{"_index": f"{self.prefix}-{idx}", "_source": d} for d in docs])

    def save_analysis(self, scenario, snapshot):
        self._run = uuid.uuid4().hex[:12]
        tag = {"run_id": self._run, "scenario": scenario}
        self._bulk("incidents", [{**tag, **i} for i in snapshot.get("incidents", [])])
        self._bulk("alerts", [{**tag, **a} for a in snapshot.get("alerts", [])])
        self._bulk("events", [{**tag, **e} for e in snapshot.get("events", [])])
        self.client.indices.refresh(index=f"{self.prefix}-*")
        return self._run

    def _q(self, idx, body, limit):
        r = self.client.search(index=f"{self.prefix}-{idx}", body=body, size=limit)
        return [h["_source"] for h in r.get("hits", {}).get("hits", [])]

    def counts(self):
        out = {}
        for idx in ("incidents", "alerts", "events", "audit"):
            try:
                out[idx] = self.client.count(index=f"{self.prefix}-{idx}")["count"]
            except Exception:
                out[idx] = 0
        return out

    def recent_incidents(self, limit=50):
        return self._q("incidents", {"query": {"match_all": {}}}, limit)

    def recent_alerts(self, limit=200):
        return self._q("alerts", {"query": {"match_all": {}}}, limit)

    def search_events(self, q, limit=200):
        return self._q("events", {"query": {"multi_match": {"query": q,
                       "fields": ["summary", "source", "host"]}}}, limit)

    def append_audit(self, actor, action, detail=""):
        entry = {"id": uuid.uuid4().hex[:12], "at": _now(),
                 "actor": actor, "action": action, "detail": detail}
        self.client.index(index=f"{self.prefix}-audit", body=entry, refresh=True)
        return entry

    def audit(self, limit=100):
        return self._q("audit", {"query": {"match_all": {}},
                                  "sort": [{"at": "desc"}]}, limit)

    def list_runs(self, limit=200):
        body = {"size": 0, "aggs": {"runs": {"terms": {
            "field": "run_id.keyword", "size": limit,
            "order": {"first": "desc"}},
            "aggs": {"first": {"min": {"field": "run_id.keyword"}}}}}}
        try:
            r = self.client.search(index=f"{self.prefix}-events", body=body)
            buckets = r.get("aggregations", {}).get("runs", {}).get("buckets", [])
            return [{"run_id": b["key"], "count": b["doc_count"]} for b in buckets]
        except Exception:
            return []

    def prune_runs(self, keep_ids):
        keep = list(keep_ids or [])
        q = {"bool": {"must_not": [{"terms": {"run_id.keyword": keep}}]}} if keep \
            else {"match_all": {}}
        dropped = 0
        for idx in ("incidents", "alerts", "events"):
            try:
                r = self.client.delete_by_query(index=f"{self.prefix}-{idx}",
                                                body={"query": q}, refresh=True, conflicts="proceed")
                dropped += r.get("deleted", 0)
            except Exception:
                pass
        return dropped


# --------------------------------------------------------------------------- cold tier
class ColdArchive:
    """Object-store cold tier — immutable, gzip-compressed run snapshots for cheap,
    long-horizon retention. Writes to an S3/MinIO bucket when boto3 and a bucket are
    configured (NERVE_COLD_BUCKET, optional NERVE_COLD_ENDPOINT for MinIO/S3-compatible),
    otherwise to a local object directory. Cold objects are write-once and read on
    restore; the hot tier serves live queries."""

    def __init__(self, path: str = "", bucket: str = "", prefix: str = "nerve/cold",
                 endpoint: str = ""):
        self.prefix = prefix.strip("/")
        self.bucket = bucket
        self.s3 = None
        if bucket:
            import boto3  # import-guarded by make_store
            self.s3 = boto3.client("s3", endpoint_url=endpoint or None)
        self.path = path or os.environ.get("NERVE_COLD_PATH") or "./nerve-cold"
        if not self.s3:
            os.makedirs(os.path.join(self.path, self.prefix), exist_ok=True)

    @property
    def kind(self) -> str:
        return "s3" if self.s3 else "filesystem"

    def ready(self) -> bool:
        try:
            if self.s3:
                self.s3.head_bucket(Bucket=self.bucket)
            else:
                os.makedirs(os.path.join(self.path, self.prefix), exist_ok=True)
            return True
        except Exception:
            return False

    def _key(self, run_id: str) -> str:
        return f"{self.prefix}/{run_id}.json.gz"

    def _fspath(self, run_id: str) -> str:
        return os.path.join(self.path, self._key(run_id))

    def put(self, run_id: str, scenario: str, snapshot: dict) -> str:
        """Archive one run snapshot immutably. Returns the cold object key."""
        import gzip
        manifest = {"run_id": run_id, "scenario": scenario, "archived_at": _now(),
                    "counts": {k: len(snapshot.get(k, []) or [])
                               for k in ("incidents", "alerts", "events")}}
        blob = gzip.compress(json.dumps({"manifest": manifest, "snapshot": snapshot}).encode())
        key = self._key(run_id)
        if self.s3:
            self.s3.put_object(Bucket=self.bucket, Key=key, Body=blob,
                               ContentType="application/gzip", ContentEncoding="gzip")
        else:
            p = self._fspath(run_id)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as fh:
                fh.write(blob)
        return key

    def get(self, run_id: str) -> dict | None:
        """Read back one archived run ({manifest, snapshot}), or None if absent."""
        import gzip
        try:
            if self.s3:
                blob = self.s3.get_object(Bucket=self.bucket, Key=self._key(run_id))["Body"].read()
            else:
                with open(self._fspath(run_id), "rb") as fh:
                    blob = fh.read()
            return json.loads(gzip.decompress(blob).decode())
        except Exception:
            return None

    def list(self, limit: int = 500) -> list:
        """List archived run manifests, newest first."""
        out = []
        if self.s3:
            try:
                paginator = self.s3.get_paginator("list_objects_v2")
                for page in paginator.paginate(Bucket=self.bucket, Prefix=f"{self.prefix}/"):
                    for o in page.get("Contents", []):
                        rid = os.path.basename(o["Key"]).split(".")[0]
                        out.append({"run_id": rid, "size": o.get("Size", 0),
                                    "archived_at": o.get("LastModified", "").__str__()})
            except Exception:
                return []
        else:
            d = os.path.join(self.path, self.prefix)
            try:
                for name in os.listdir(d):
                    if name.endswith(".json.gz"):
                        fp = os.path.join(d, name)
                        out.append({"run_id": name.split(".")[0],
                                    "size": os.path.getsize(fp),
                                    "archived_at": datetime.fromtimestamp(
                                        os.path.getmtime(fp), timezone.utc).isoformat()})
            except Exception:
                return []
        out.sort(key=lambda x: x.get("archived_at", ""), reverse=True)
        return out[:limit]

    def count(self) -> int:
        return len(self.list(limit=100000))


# --------------------------------------------------------------------------- tiered (hot+cold)
class TieredStore(Store):
    """Hot search tier + object-store cold tier. Every analysis is written to the hot
    backend (fast, queryable) AND archived immutably to the cold tier. A rollover policy
    ages runs out of the hot tier by count and age, while the cold archive keeps them for
    the full retention horizon; archived runs are restored on demand (read-through)."""
    kind = "tiered"

    def __init__(self, hot: Store, cold: ColdArchive,
                 max_hot_runs: int = 50, max_hot_age_days: float = 7.0):
        self.hot = hot
        self.cold = cold
        self.max_hot_runs = int(max_hot_runs)
        self.max_hot_age_days = float(max_hot_age_days)

    def ready(self):
        return self.hot.ready()

    def info(self):
        return {"backend": self.kind, "ready": self.ready(),
                "hot": self.hot.info(),
                "cold": {"tier": self.cold.kind, "ready": self.cold.ready(),
                         "archived": self.cold.count()},
                "policy": {"max_hot_runs": self.max_hot_runs,
                           "max_hot_age_days": self.max_hot_age_days}}

    def save_analysis(self, scenario, snapshot):
        run_id = self.hot.save_analysis(scenario, snapshot)   # hot tier (live)
        try:
            self.cold.put(run_id, scenario, snapshot)         # cold tier (immutable)
        except Exception as e:  # noqa: BLE001
            log.warning("cold archive write failed for run %s (%s)", run_id, e)
        self._rollover()
        return run_id

    def _rollover(self) -> int:
        """Age runs out of the hot tier by count and age; cold retains them."""
        runs = self.hot.list_runs(limit=100000)
        if not runs:
            return 0
        keep = [r["run_id"] for r in runs[:self.max_hot_runs]]
        if self.max_hot_age_days > 0:
            cutoff = datetime.now(timezone.utc).timestamp() - self.max_hot_age_days * 86400
            fresh = []
            for r in runs[:self.max_hot_runs]:
                ca = r.get("created_at") or ""
                try:
                    ts = datetime.fromisoformat(ca.replace("Z", "+00:00")).timestamp()
                except Exception:
                    ts = datetime.now(timezone.utc).timestamp()
                if ts >= cutoff:
                    fresh.append(r["run_id"])
            keep = fresh or keep[:1]      # never prune the newest run
        if len(keep) < len(runs):
            return self.hot.prune_runs(keep)
        return 0

    # ---- live queries served from the hot tier
    def counts(self):
        c = self.hot.counts()
        c["archived"] = self.cold.count()
        return c

    def recent_incidents(self, limit=50):
        return self.hot.recent_incidents(limit)

    def recent_alerts(self, limit=200):
        return self.hot.recent_alerts(limit)

    def search_events(self, q, limit=200):
        return self.hot.search_events(q, limit)

    def append_audit(self, actor, action, detail=""):
        return self.hot.append_audit(actor, action, detail)

    def audit(self, limit=100):
        return self.hot.audit(limit)

    def list_runs(self, limit=200):
        return self.hot.list_runs(limit)

    def prune_runs(self, keep_ids):
        return self.hot.prune_runs(keep_ids)

    # ---- cold-tier access
    def archive_list(self, limit=500):
        return self.cold.list(limit)

    def restore_run(self, run_id: str):
        """Restore an archived run from the cold tier back into the hot tier for querying."""
        rec = self.cold.get(run_id)
        if not rec:
            return None
        snap = rec.get("snapshot", {})
        self.hot.save_analysis(rec.get("manifest", {}).get("scenario", "restored"), snap)
        return rec.get("manifest", {})


# --------------------------------------------------------------------------- factory
def _storage_cfg() -> dict:
    return getattr(nerve_config, "STORAGE", {}) or {}


def _make_hot(kind: str, cfg: dict) -> Store:
    if kind in ("sql", "postgres", "postgresql"):
        dsn = os.environ.get("DATABASE_URL") or cfg.get("dsn") or "sqlite:///./nerve.db"
        s = SqlStore(dsn)
        log.info("RAT Flea Cortex store: sql (%s)", s.engine.dialect.name)
        return s
    if kind in ("opensearch", "elasticsearch"):
        url = os.environ.get("OPENSEARCH_URL") or cfg.get("url")
        if not url:
            raise RuntimeError("OPENSEARCH_URL not set")
        s = OpenSearchStore(url)
        log.info("RAT Flea Cortex store: opensearch (%s)", url)
        return s
    raise RuntimeError(f"unknown hot backend '{kind}'")


def _make_cold(cold_cfg: dict) -> ColdArchive:
    bucket = os.environ.get("NERVE_COLD_BUCKET") or cold_cfg.get("bucket") or ""
    endpoint = os.environ.get("NERVE_COLD_ENDPOINT") or cold_cfg.get("endpoint") or ""
    prefix = os.environ.get("NERVE_COLD_PREFIX") or cold_cfg.get("prefix") or "nerve/cold"
    path = os.environ.get("NERVE_COLD_PATH") or cold_cfg.get("path") or ""
    return ColdArchive(path=path, bucket=bucket, prefix=prefix, endpoint=endpoint)


def make_store() -> Store:
    cfg = _storage_cfg()
    kind = (os.environ.get("NERVE_STORE") or cfg.get("backend") or "memory").lower()
    try:
        if kind in ("sql", "postgres", "postgresql", "opensearch", "elasticsearch"):
            return _make_hot(kind, cfg)
        if kind == "tiered":
            # hot backend: config storage.hot (default opensearch), cold: storage.cold
            hot_kind = (os.environ.get("NERVE_HOT_STORE")
                        or cfg.get("hot") or "opensearch").lower()
            hot = _make_hot(hot_kind, cfg)
            cold = _make_cold(cfg.get("cold", {}) or {})
            pol = cfg.get("policy", {}) or {}
            s = TieredStore(hot, cold,
                            max_hot_runs=int(os.environ.get("NERVE_HOT_MAX_RUNS",
                                             pol.get("max_hot_runs", 50))),
                            max_hot_age_days=float(os.environ.get("NERVE_HOT_MAX_AGE_DAYS",
                                                   pol.get("max_hot_age_days", 7))))
            log.info("RAT Flea Cortex store: tiered (hot=%s, cold=%s)", hot.kind, cold.kind)
            return s
    except Exception as e:  # noqa: BLE001
        log.warning("store backend '%s' unavailable (%s); using memory", kind, e)
    return MemoryStore()
