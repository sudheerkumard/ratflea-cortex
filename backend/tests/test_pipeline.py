# SPDX-License-Identifier: Apache-2.0
"""NERVE-PS continuous-capture pipeline: bounded memory, batching, resilience, streaming decode."""
import os
import tempfile
import time

from app import pipeline


def _collector():
    got = {"batches": [], "lines": []}

    def sink(lines):
        got["batches"].append(list(lines))
        got["lines"].extend(lines)
        return True
    return sink, got


def test_bounded_queue_drops_oldest():
    p = pipeline.ContinuousPipeline(lambda l: True, queue_max=3)
    for i in range(5):
        p.feed_line(f"line-{i}")
    assert p.depth() == 3
    assert p.m["dropped"] == 2
    kept = p._drain(10)
    assert kept == ["line-2", "line-3", "line-4"]     # oldest two dropped


def test_batching_and_full_drain():
    sink, got = _collector()
    p = pipeline.ContinuousPipeline(sink, queue_max=100000, batch=500)
    for i in range(1200):
        p.feed_line(f"l{i}")
    sent = 0
    while True:
        n = p.flush_once()
        if not n:
            break
        sent += n
    assert sent == 1200 and p.m["forwarded"] == 1200
    assert len(got["batches"][0]) == 500              # batched, not one-by-one


def test_forward_failure_requeues_then_succeeds():
    state = {"ok": False}
    p = pipeline.ContinuousPipeline(lambda l: state["ok"], queue_max=1000, batch=10)
    for i in range(10):
        p.feed_line(f"x{i}")
    assert p.flush_once() == 0                         # sink down
    assert p.m["forward_errors"] == 1 and p.depth() == 10   # nothing lost — requeued
    state["ok"] = True
    assert p.flush_once() == 10 and p.m["forwarded"] == 10


def test_continuous_forwarder_thread():
    sink, got = _collector()
    p = pipeline.ContinuousPipeline(sink, queue_max=1000, batch=50, flush_interval=0.1).start()
    try:
        for i in range(120):
            p.feed_line(f"t{i}")
        time.sleep(0.5)                                # forwarder drains while we run
    finally:
        m = p.stop()
    assert m["forwarded"] == 120 and m["queue_depth"] == 0


def _write_modbus_pcap(path, n=3):
    from scapy.all import Ether, IP, TCP, Raw, wrpcap
    # MBAP: txn,proto,len,unit,fc=3(read holding),start=0,count=10
    mb = b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x0a"
    pkts = [Ether() / IP(src="10.0.0.5", dst="10.0.1.10") / TCP(sport=40000 + i, dport=502) / Raw(mb)
            for i in range(n)]
    pkts.append(Ether() / IP(src="10.0.0.9", dst="8.8.8.8") / TCP(sport=5555, dport=443) / Raw(b"junk"))
    wrpcap(path, pkts)


def test_stream_pcap_decodes_without_loading_all():
    sink, got = _collector()
    p = pipeline.ContinuousPipeline(sink, queue_max=1000, batch=100)
    fd, path = tempfile.mkstemp(suffix=".pcap")
    os.close(fd)
    try:
        _write_modbus_pcap(path, n=3)
        pipeline.stream_pcap(path, p)
    finally:
        os.unlink(path)
    assert p.m["captured"] == 4 and p.m["decoded"] == 3 and p.m["non_ot"] == 1
    p.flush_once()
    assert any("protocol=ModbusTCP" in ln for ln in got["lines"])
    assert p.m["protocols"].get("ModbusTCP") == 3


def test_metrics_shape():
    p = pipeline.ContinuousPipeline(lambda l: True)
    m = p.metrics()
    for k in ("captured", "decoded", "forwarded", "dropped", "forward_errors",
              "queue_depth", "queue_max", "uptime_s", "protocols"):
        assert k in m


def test_run_continuous_pcap_end_to_end(monkeypatch):
    from app import sensor
    sink, got = _collector()
    monkeypatch.setattr(pipeline, "http_sink", lambda *a, **k: sink)
    fd, path = tempfile.mkstemp(suffix=".pcap")
    os.close(fd)
    try:
        _write_modbus_pcap(path, n=5)
        m = sensor.run_continuous(forward_url="http://collector.local/api/ingest/telemetry",
                                  pcap=path, tenant="Riverside", batch=10)
    finally:
        os.unlink(path)
    assert m["decoded"] == 5 and m["forwarded"] == 5 and m["queue_depth"] == 0
    assert all("protocol=ModbusTCP" in ln for ln in got["lines"])
