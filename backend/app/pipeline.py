# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""NERVE-PS continuous-capture pipeline.

Replaces the earlier "sniff everything into a list, then decode, then forward" model
(which bought unbounded memory and no forwarding until capture ended) with a real
streaming pipeline that runs continuously at bounded memory:

    capture (one packet at a time)  ->  decode immediately  ->  bounded queue
                                                               ->  batched forwarder thread  ->  collector

Design points a production passive sensor needs:

* **Bounded memory.** The queue has a hard cap. When the collector can't keep up the
  sensor must not grow without limit, so the default back-pressure policy is
  *drop-oldest* with a counted ``dropped`` metric — loss is visible, never silent, and
  memory is safe. (Phase 2 replaces drop with disk-backed store-and-forward.)
* **Continuous forwarding.** A forwarder thread drains the queue in batches, triggered by
  batch size *or* a flush interval — telemetry flows while capture continues.
* **Best-effort resilience.** If the collector call fails the batch is re-queued at the
  front to retry next cycle (degrading to drop-oldest under sustained outage, counted),
  which is the seam phase-2 store-and-forward slots into.
* **Live metrics & graceful stop.** captured / decoded / forwarded / dropped / queue depth
  / forward errors / protocols / uptime, and a clean ``stop()``.

Capture is injectable: live uses scapy ``AsyncSniffer(store=False, prn=...)``; file-replay
streams via ``PcapReader`` (never ``rdpcap``); tests feed packets or lines directly. The
pipeline never transmits to the monitored network — it only reads.
"""
from __future__ import annotations

import datetime as _dt
import json
import threading
import time
import urllib.request
from collections import deque

from . import wire

_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # collector is internal


def _ts(epoch=None) -> str:
    tz = _dt.timezone.utc
    t = _dt.datetime.fromtimestamp(epoch, tz) if epoch else _dt.datetime.now(tz)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def http_sink(url: str, api_key: str = "", sensor: str = "nerve-ps",
              tenant: str = "default", site: str = ""):
    """Default sink: POST newline-delimited telemetry to the collector. Returns bool ok.

    Tags the batch with sensor/tenant/site so multi-tenant routing and isolation apply
    at the collector (see TelemetryBody / tenant isolation)."""
    headers = {"Content-Type": "application/json", **({"X-API-Key": api_key} if api_key else {})}

    def _send(lines: list) -> bool:
        payload = json.dumps({"lines": "\n".join(lines), "sensor": sensor,
                              "tenant": tenant, "site": site}).encode()
        req = urllib.request.Request(url, data=payload, method="POST", headers=headers)
        try:
            _NO_PROXY.open(req, timeout=15).read()
            return True
        except Exception:
            return False
    return _send


class ContinuousPipeline:
    def __init__(self, sink, *, queue_max: int = 50000, batch: int = 500,
                 flush_interval: float = 2.0, tenant: str = "default", site: str = "",
                 spool_dir: str = "", spool_max_bytes: int = 512 * 1024 * 1024,
                 spool_segment_bytes: int = 4 * 1024 * 1024):
        self.sink = sink
        self.queue_max = int(queue_max)
        self.batch = int(batch)
        self.flush_interval = float(flush_interval)
        self.tenant, self.site = tenant, site
        self._q: deque = deque()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._fwd_thread: threading.Thread | None = None
        # phase-2 disk store-and-forward: durable spill on collector outage, ordered replay
        self.spool = None
        if spool_dir:
            from .spool import DiskSpool
            self.spool = DiskSpool(spool_dir, max_bytes=spool_max_bytes,
                                   segment_bytes=spool_segment_bytes)
        self.m = {"captured": 0, "decoded": 0, "non_ot": 0, "forwarded": 0,
                  "dropped": 0, "forward_errors": 0, "bytes_in": 0,
                  "spooled": 0, "replayed": 0, "protocols": {}, "started_at": None}

    # ---- ingest (called from the capture thread, once per packet) ----
    def feed(self, pkt) -> None:
        self.m["captured"] += 1
        try:
            self.m["bytes_in"] += len(bytes(pkt))
        except Exception:
            pass
        try:
            f = wire.decode_packet(pkt)
        except Exception:
            f = None
        if not f or "protocol" not in f:
            self.m["non_ot"] += 1
            return
        epoch = float(getattr(pkt, "time", 0)) or None
        self._enqueue(wire.to_line(_ts(epoch), f))
        self.m["decoded"] += 1
        self.m["protocols"][f["protocol"]] = self.m["protocols"].get(f["protocol"], 0) + 1

    def feed_line(self, line: str) -> None:
        """Enqueue an already-decoded telemetry line (used by tests / adapters)."""
        self._enqueue(line)

    def _enqueue(self, line: str) -> None:
        with self._lock:
            while len(self._q) >= self.queue_max:      # bounded memory: drop-oldest, counted
                self._q.popleft()
                self.m["dropped"] += 1
            self._q.append(line)

    def _drain(self, n: int) -> list:
        with self._lock:
            out = [self._q.popleft() for _ in range(min(n, len(self._q)))]
        return out

    def _requeue_front(self, lines: list) -> None:
        with self._lock:
            for ln in reversed(lines):
                if len(self._q) >= self.queue_max:
                    self.m["dropped"] += 1
                    continue
                self._q.appendleft(ln)

    def depth(self) -> int:
        with self._lock:
            return len(self._q)

    # ---- forwarder thread ----
    def flush_once(self) -> int:
        """Forward up to one batch, preserving global FIFO. Returns memory lines forwarded.

        Order: the disk spool (if any) is always OLDER than the in-memory queue, so it is
        replayed first. While the collector is down, new in-memory batches are spilled to
        the spool (durable, ordered after what's already there) rather than dropped.
        """
        # 1) drain the older disk spool first
        if self.spool and self.spool.segments():
            self.m["replayed"] += self.spool.replay(self.sink, self.batch)
            if self.spool.segments():                  # sink still down
                batch = self._drain(self.batch)
                if batch:                              # keep new data durable + ordered
                    self.m["spooled"] += self.spool.append(batch)
                self.m["forward_errors"] += 1
                return 0
        # 2) spool empty -> forward a memory batch
        batch = self._drain(self.batch)
        if not batch:
            return 0
        if self.sink(batch):
            self.m["forwarded"] += len(batch)
            return len(batch)
        self.m["forward_errors"] += 1
        if self.spool is not None:
            self.m["spooled"] += self.spool.append(batch)   # durable spill
        else:
            self._requeue_front(batch)                      # no spool: in-memory retry
        return 0

    def _forward_loop(self) -> None:
        last = time.monotonic()
        while not self._stop.is_set():
            if self.depth() >= self.batch or (time.monotonic() - last) >= self.flush_interval:
                while self.flush_once() and not self._stop.is_set():
                    pass
                last = time.monotonic()
            self._stop.wait(min(self.flush_interval, 0.25))
        while self.flush_once():                        # final drain on stop
            pass

    def start(self) -> "ContinuousPipeline":
        self.m["started_at"] = time.time()
        self._fwd_thread = threading.Thread(target=self._forward_loop, daemon=True,
                                            name="nerve-ps-forwarder")
        self._fwd_thread.start()
        return self

    def stop(self, drain: bool = True) -> dict:
        self._stop.set()
        if self._fwd_thread:
            self._fwd_thread.join(timeout=30)
        if drain:
            while self.flush_once():
                pass
        return self.metrics()

    def metrics(self) -> dict:
        started = self.m["started_at"]
        out = {**self.m, "queue_depth": self.depth(), "queue_max": self.queue_max,
               "uptime_s": round(time.time() - started, 1) if started else 0.0}
        out["spool"] = self.spool.stats() if self.spool else None
        return out


# --------------------------------------------------------------------------- capture sources
def stream_pcap(path: str, pipe: ContinuousPipeline, max_packets: int = 0) -> None:
    """Stream a PCAP packet-by-packet (constant memory) into the pipeline."""
    from scapy.all import PcapReader
    n = 0
    with PcapReader(path) as pr:
        for pkt in pr:
            pipe.feed(pkt)
            n += 1
            if max_packets and n >= max_packets:
                break


def capture_live(iface: str, pipe: ContinuousPipeline, bpf: str = ""):
    """Start a read-only live capture (store=False) feeding the pipeline. Returns the sniffer."""
    from scapy.all import AsyncSniffer
    kw = {"iface": iface, "store": False, "prn": pipe.feed}
    if bpf:
        kw["filter"] = bpf
    sn = AsyncSniffer(**kw)
    sn.start()
    return sn
