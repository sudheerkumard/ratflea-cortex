# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Hot + object-store cold tiering: archival, rollover policy, and read-through restore.
The hot tier is SqlStore on SQLite; the cold tier is a filesystem object store in a
tmp dir (the same ColdArchive serves S3/MinIO when a bucket is configured)."""
import os
import uuid

import pytest

from app.store import SqlStore, ColdArchive, TieredStore


def _snap(n_alerts=2, n_events=3):
    return {
        "incidents": [{"id": "I1", "sev": "high", "title": "t"}],
        "alerts": [{"rule_id": f"R{i}", "severity": "high", "engine": "match",
                    "ts": "2026-01-01T00:00:00Z", "detail": f"a{i}"} for i in range(n_alerts)],
        "events": [{"ts": "2026-01-01T00:00:00Z", "source": "ICS", "domain": "ot",
                    "host": "plc1", "summary": f"e{i}"} for i in range(n_events)],
    }


def _tiered(tmp_path, max_runs=3, max_age=0.0):
    hot = SqlStore(f"sqlite:///{tmp_path}/hot-{uuid.uuid4().hex}.db", keep_runs=10000)
    cold = ColdArchive(path=str(tmp_path / "cold"))
    return TieredStore(hot, cold, max_hot_runs=max_runs, max_hot_age_days=max_age)


def test_cold_archive_put_get_roundtrip(tmp_path):
    cold = ColdArchive(path=str(tmp_path))
    assert cold.kind == "filesystem" and cold.ready()
    cold.put("run0001", "scenarioA", _snap())
    rec = cold.get("run0001")
    assert rec["manifest"]["scenario"] == "scenarioA"
    assert rec["manifest"]["counts"]["alerts"] == 2
    assert len(rec["snapshot"]["events"]) == 3
    assert cold.get("nope") is None


def test_save_writes_both_tiers(tmp_path):
    st = _tiered(tmp_path)
    rid = st.save_analysis("live", _snap())
    # hot tier queryable
    assert st.counts()["alerts"] == 2
    assert any(r["run_id"] == rid for r in st.list_runs())
    # cold tier has the immutable copy
    assert st.cold.get(rid) is not None
    assert st.counts()["archived"] == 1


def test_rollover_by_count_keeps_cold(tmp_path):
    st = _tiered(tmp_path, max_runs=3)
    ids = [st.save_analysis("live", _snap()) for _ in range(6)]
    # hot keeps only the newest 3 runs; cold retains all 6
    hot_runs = {r["run_id"] for r in st.list_runs()}
    assert len(hot_runs) == 3
    assert hot_runs == set(ids[-3:])
    assert st.cold.count() == 6
    # every aged-out run is still restorable from cold
    for rid in ids[:3]:
        assert st.cold.get(rid) is not None


def test_restore_from_cold_rehydrates_hot(tmp_path):
    st = _tiered(tmp_path, max_runs=2)
    ids = [st.save_analysis("live", _snap()) for _ in range(5)]
    aged = ids[0]
    assert aged not in {r["run_id"] for r in st.list_runs()}   # rolled out of hot
    manifest = st.restore_run(aged)
    assert manifest and manifest["run_id"] == aged
    # it is back in the hot tier (newest run now carries the restored snapshot)
    assert st.counts()["alerts"] == 2


def test_restore_missing_run_returns_none(tmp_path):
    st = _tiered(tmp_path)
    assert st.restore_run("deadbeef") is None


def test_info_reports_both_tiers_and_policy(tmp_path):
    st = _tiered(tmp_path, max_runs=5, max_age=7)
    st.save_analysis("live", _snap())
    info = st.info()
    assert info["backend"] == "tiered"
    assert info["hot"]["backend"] == "sql"
    assert info["cold"]["tier"] == "filesystem"
    assert info["cold"]["archived"] == 1
    assert info["policy"]["max_hot_runs"] == 5
    assert info["policy"]["max_hot_age_days"] == 7


def test_sqlstore_prune_runs_direct(tmp_path):
    hot = SqlStore(f"sqlite:///{tmp_path}/p.db", keep_runs=10000)
    ids = [hot.save_analysis("s", _snap()) for _ in range(4)]
    dropped = hot.prune_runs(ids[-1:])      # keep only newest
    assert dropped == 3
    assert {r["run_id"] for r in hot.list_runs()} == {ids[-1]}


def test_archive_endpoints_non_tiered_backend():
    """On the default (memory) backend the archive endpoints degrade gracefully."""
    from fastapi.testclient import TestClient
    from app.main import app
    client = TestClient(app)
    r = client.get("/api/store/archive")
    assert r.status_code == 200
    body = r.json()
    assert body["tiered"] is False and body["archived"] == []
    r = client.post("/api/store/archive/restore", json={"run_id": "x"})
    assert r.status_code == 400
