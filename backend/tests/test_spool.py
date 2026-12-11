# SPDX-License-Identifier: Apache-2.0
"""Disk store-and-forward: durability, ordering, bounded disk, restart, partial progress."""
import tempfile

import pytest

from app import pipeline
from app.spool import DiskSpool


@pytest.fixture()
def spooldir():
    with tempfile.TemporaryDirectory() as d:
        yield d


def _toggle_sink():
    """Sink whose health is flippable; records everything it accepts, in order."""
    state = {"ok": True, "got": []}

    def sink(lines):
        if not state["ok"]:
            return False
        state["got"].extend(lines)
        return True
    return sink, state


# --------------------------------------------------------------------------- spool unit
def test_append_replay_roundtrip(spooldir):
    sp = DiskSpool(spooldir, segment_bytes=64)
    sink, st = _toggle_sink()
    sp.append([f"l{i}" for i in range(10)])
    assert sp.pending_lines() == 10
    sp.replay(sink, batch=4)
    assert st["got"] == [f"l{i}" for i in range(10)]        # order preserved
    assert sp.pending_lines() == 0 and sp.segments() == []  # drained segments deleted


def test_replay_stops_and_keeps_remainder_when_sink_down(spooldir):
    sp = DiskSpool(spooldir, segment_bytes=10_000_000)
    sink, st = _toggle_sink()
    sp.append([f"l{i}" for i in range(20)])
    st["ok"] = False
    sp.replay(sink, batch=5)
    assert st["got"] == [] and sp.pending_lines() == 20     # nothing lost while down
    st["ok"] = True
    sp.replay(sink, batch=5)
    assert st["got"] == [f"l{i}" for i in range(20)]        # recovers in order


def test_partial_segment_progress_survives(spooldir):
    # one big segment; sink accepts 2 batches then dies -> remainder persisted, no dupes
    sp = DiskSpool(spooldir, segment_bytes=10_000_000)
    sp.append([f"l{i}" for i in range(50)])
    state = {"accept": 20, "got": []}

    def sink(lines):
        if state["accept"] <= 0:
            return False
        state["got"].extend(lines)
        state["accept"] -= len(lines)
        return True
    sp.replay(sink, batch=10)
    assert state["got"] == [f"l{i}" for i in range(20)]
    assert sp.pending_lines() == 30                          # exactly the un-sent remainder
    # recover with a fresh healthy sink -> remaining 30, no duplicates
    sink2, st2 = _toggle_sink()
    sp.replay(sink2, batch=10)
    assert st2["got"] == [f"l{i}" for i in range(20, 50)]


def test_bounded_disk_drops_oldest(spooldir):
    sp = DiskSpool(spooldir, max_bytes=200, segment_bytes=50)
    for i in range(200):
        sp.append([f"line-{i:04d}"])
    assert sp.pending_bytes() <= 200 + 50          # capped (allow one in-flight segment slack)
    assert sp.dropped_lines > 0                    # oldest dropped, counted
    # what remains is the newest data, still in order
    sink, st = _toggle_sink()
    sp.replay(sink)
    assert st["got"] == sorted(st["got"])
    assert st["got"][-1] == "line-0199"


def test_survives_restart(spooldir):
    sp = DiskSpool(spooldir, segment_bytes=64)
    sp.append([f"l{i}" for i in range(15)])
    del sp                                          # simulate process exit
    sp2 = DiskSpool(spooldir, segment_bytes=64)     # fresh instance, same dir
    sink, st = _toggle_sink()
    sp2.replay(sink, batch=4)
    assert st["got"] == [f"l{i}" for i in range(15)]


# --------------------------------------------------------------------------- pipeline integration
def test_pipeline_spills_on_outage_then_recovers_in_order(spooldir):
    sink, st = _toggle_sink()
    p = pipeline.ContinuousPipeline(sink, queue_max=100000, batch=25, spool_dir=spooldir)
    # collector is DOWN: feed 100 lines, flush -> all spilled to disk, none lost
    st["ok"] = False
    for i in range(100):
        p.feed_line(f"a{i:03d}")
    while p.depth():
        p.flush_once()
    assert p.m["spooled"] == 100 and p.spool.pending_lines() == 100
    # collector RECOVERS: feed 20 more; flushes replay spool (older) first, then memory
    st["ok"] = True
    for i in range(20):
        p.feed_line(f"b{i:03d}")
    for _ in range(20):
        p.flush_once()
    assert st["got"] == [f"a{i:03d}" for i in range(100)] + [f"b{i:03d}" for i in range(20)]
    assert p.spool.pending_lines() == 0
    m = p.metrics()
    assert m["spool"]["pending_bytes"] == 0 and m["replayed"] == 100
