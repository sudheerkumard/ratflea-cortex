# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

NERVE-PS — native passive sensor.

A read-only sensor that observes OT traffic (from a live SPAN/TAP interface or a
capture file), decodes it to RAT Flea Cortex normalized telemetry (app.wire), and forwards
it to the RAT Flea Cortex collector. It never transmits to the monitored network.

  * file mode   — decode a PCAP/PCAPNG and forward (offline validation, air-gapped)
  * live mode   — sniff an interface (requires capture privilege) and forward
  * forward     — POST newline-delimited telemetry to the collector, or emit to stdout

CLI: sensor/nerve-ps  (see --help)
"""
from __future__ import annotations

import datetime as _dt
import json
import urllib.request

from . import wire

STATS = {"packets": 0, "decoded": 0, "forwarded": 0, "protocols": {}}


def _ts(epoch=None):
    tz = _dt.timezone.utc
    t = _dt.datetime.fromtimestamp(epoch, tz) if epoch else _dt.datetime.now(tz)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def decode_packets(pkts, stats=None) -> list:
    """Decode an iterable of scapy packets into RAT Flea Cortex telemetry lines."""
    st = stats if stats is not None else STATS
    lines = []
    for pkt in pkts:
        st["packets"] += 1
        try:
            f = wire.decode_packet(pkt)
        except Exception:
            f = None
        if not f or "protocol" not in f:
            continue
        epoch = float(getattr(pkt, "time", 0)) or None
        lines.append(wire.to_line(_ts(epoch), f))
        st["decoded"] += 1
        st["protocols"][f["protocol"]] = st["protocols"].get(f["protocol"], 0) + 1
    return lines


def read_pcap(path: str, max_packets: int = 100000, stats=None) -> list:
    from scapy.all import rdpcap
    pkts = rdpcap(path)
    return decode_packets(pkts[:max_packets], stats=stats)


def sniff_live(iface: str, count: int = 0, timeout: int = 0, bpf: str = "", stats=None) -> list:
    """Sniff a live interface (read-only). Requires capture privilege."""
    from scapy.all import sniff
    kw = {"iface": iface, "store": True}
    if count:
        kw["count"] = count
    if timeout:
        kw["timeout"] = timeout
    if bpf:
        kw["filter"] = bpf
    pkts = sniff(**kw)
    return decode_packets(pkts, stats=stats)


def forward(lines: list, url: str, api_key: str = "", batch: int = 500, stats=None) -> int:
    """POST newline-delimited telemetry to the collector. Returns lines forwarded."""
    st = stats if stats is not None else STATS
    sent = 0
    for i in range(0, len(lines), batch):
        chunk = lines[i:i + batch]
        payload = json.dumps({"lines": "\n".join(chunk)}).encode()
        req = urllib.request.Request(url, data=payload, method="POST",
                                     headers={"Content-Type": "application/json",
                                              **({"X-API-Key": api_key} if api_key else {})})
        try:
            urllib.request.urlopen(req, timeout=15).read()  # noqa: S310
            sent += len(chunk)
            st["forwarded"] += len(chunk)
        except Exception:
            break
    return sent


def run(source: str, is_live: bool = False, forward_url: str = "", api_key: str = "",
        iface: str = "", count: int = 0, timeout: int = 0, bpf: str = "") -> dict:
    stats = {"packets": 0, "decoded": 0, "forwarded": 0, "protocols": {}}
    lines = sniff_live(iface or source, count, timeout, bpf, stats=stats) if is_live \
        else read_pcap(source, stats=stats)
    if forward_url and lines:
        forward(lines, forward_url, api_key, stats=stats)
    stats["lines"] = lines
    return stats


def run_continuous(*, forward_url: str = "", api_key: str = "", iface: str = "", pcap: str = "",
                   bpf: str = "", tenant: str = "default", site: str = "", sensor_id: str = "nerve-ps",
                   queue_max: int = 50000, batch: int = 500, flush_interval: float = 2.0,
                   count: int = 0, timeout: int = 0, max_packets: int = 0,
                   spool_dir: str = "", spool_max_bytes: int = 512 * 1024 * 1024) -> dict:
    """Continuous streaming capture → decode → bounded queue → batched forward.

    Constant memory, forwards while capturing. For live capture it runs until `timeout`
    seconds / `count` packets / KeyboardInterrupt; for a PCAP it streams to EOF. Returns
    the final metrics. The sensor only reads — it never transmits to the monitored network.
    """
    from . import pipeline as P
    import time as _t
    sink = P.http_sink(forward_url, api_key, sensor=sensor_id, tenant=tenant, site=site) \
        if forward_url else (lambda lines: True)
    pipe = P.ContinuousPipeline(sink, queue_max=queue_max, batch=batch,
                                flush_interval=flush_interval, tenant=tenant, site=site,
                                spool_dir=spool_dir, spool_max_bytes=spool_max_bytes).start()
    try:
        if pcap:
            P.stream_pcap(pcap, pipe, max_packets=max_packets)
        else:
            sn = P.capture_live(iface, pipe, bpf)
            start = _t.monotonic()
            try:
                while True:
                    if timeout and (_t.monotonic() - start) >= timeout:
                        break
                    if count and pipe.m["captured"] >= count:
                        break
                    _t.sleep(0.2)
            except KeyboardInterrupt:
                pass
            finally:
                try:
                    sn.stop()
                except Exception:
                    pass
    finally:
        return pipe.stop()
