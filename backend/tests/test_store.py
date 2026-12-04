# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Persistence-layer tests. SQL path uses SQLite (same code runs on PostgreSQL in prod)."""
import importlib

from app import store


SNAP = {
    "incidents": [{"id": "INC-1", "sev": "Critical", "title": "Test intrusion"}],
    "alerts": [{"t": 1, "rule": {"id": "R-1", "sev": "High", "eng": "Protocol"},
                "host": "HMI-01", "detail": "unauthorized write"}],
    "events": [{"ts": 1, "source": "modbus", "domain": "ot", "host": "PLC-1",
                "summary": "write to holding register"}],
}


def test_memory_store_roundtrip():
    s = store.MemoryStore()
    s.save_analysis("water-intrusion", SNAP)
    assert s.counts()["incidents"] == 1
    assert s.recent_incidents()[0]["id"] == "INC-1"
    assert s.recent_alerts()[0]["rule"]["id"] == "R-1"
    assert len(s.search_events("register")) == 1
    s.append_audit("tester", "engine.reload", "x")
    assert s.audit()[0]["action"] == "engine.reload"


def test_sql_store_sqlite_roundtrip(tmp_path):
    dsn = f"sqlite:///{tmp_path/'t.db'}"
    s = store.SqlStore(dsn)
    assert s.ready()
    s.save_analysis("water-intrusion", SNAP)
    c = s.counts()
    assert c["incidents"] == 1 and c["alerts"] == 1 and c["events"] == 1
    assert s.recent_incidents()[0]["id"] == "INC-1"
    assert s.search_events("register")[0]["host"] == "PLC-1"
    s.append_audit("tester", "scenario.load", "water-intrusion")
    assert s.audit()[0]["actor"] == "tester"


def test_sql_store_persists_across_instances(tmp_path):
    dsn = f"sqlite:///{tmp_path/'p.db'}"
    store.SqlStore(dsn).save_analysis("s", SNAP)
    s2 = store.SqlStore(dsn)            # fresh instance, same DB file
    assert s2.counts()["incidents"] == 1    # data survived -> truly persistent


def test_sql_store_persists_slim_alerts(tmp_path):
    """Streaming persists SLIM alerts (rule_id/severity/engine) — columns must fill
    for both slim and full shapes, not only the nested-rule shape."""
    dsn = f"sqlite:///{tmp_path/'slim.db'}"
    s = store.SqlStore(dsn)
    slim = {"incidents": [], "events": [],
            "alerts": [{"id": "A1", "rule_id": "CTX-P-01", "severity": "High",
                        "engine": "Protocol", "detail": "modbus write", "ts": "2026-11-16T09:00:00Z"}]}
    s.save_analysis("live", slim)
    a = s.recent_alerts()[0]
    assert a["rule_id"] == "CTX-P-01" and a["severity"] == "High" and a["engine"] == "Protocol"


def test_sql_store_latest_run_ordering(tmp_path):
    """recent_* must return the NEWEST run — ordering can't rely on an unsequenced
    seq column (NULL on PostgreSQL)."""
    dsn = f"sqlite:///{tmp_path/'runs.db'}"
    s = store.SqlStore(dsn)
    s.save_analysis("run-old", {"incidents": [{"id": "OLD", "sev": "Low", "title": "old"}],
                                "alerts": [], "events": []})
    s.save_analysis("run-new", {"incidents": [{"id": "NEW", "sev": "High", "title": "new"}],
                                "alerts": [], "events": []})
    assert s.recent_incidents()[0]["id"] == "NEW"


def test_make_store_falls_back_to_memory(monkeypatch):
    monkeypatch.setenv("NERVE_STORE", "does-not-exist")
    assert store.make_store().kind == "memory"


def test_make_store_sql_via_env(monkeypatch, tmp_path):
    monkeypatch.setenv("NERVE_STORE", "sql")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path/'e.db'}")
    s = store.make_store()
    assert s.kind == "sql"
