#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — PCAP decode-and-validate harness.

Decodes a real OT packet capture into RAT Flea Cortex normalized telemetry lines and (with
--analyse) runs them through the engine. This is how a real capture is validated
end-to-end: PCAP -> decoded fields -> RAT Flea Cortex normalization -> detections.

It extracts protocol + function from the packet (ports, L2 ethertypes, protocol
offsets; scapy dissectors for Modbus/EtherNet-IP/EtherCAT), and emits lines in the
REAL decoder field names (protocol=, function_code=, service=, …) that
config/engine/field_map.yaml normalizes.

Usage:
  python3 -I samples/validation/decode_pcap.py <file.pcap> [--analyse] [--max N]

NOTE: point this at captures you are licensed to use. RAT Flea Cortex ships NO third-party
captures; see samples/PROVENANCE.md.
"""
import argparse
import hashlib
import os
import sys

# Use the canonical decoder shipped in the product (single source of truth): the
# NERVE-PS sensor (app.sensor) and this harness decode identically via app.wire.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "backend"))
from app import wire  # noqa: E402
from scapy.all import rdpcap  # noqa: E402

decode_packet = wire.decode_packet


def to_line(ts, f):
    return wire.to_line(ts, f, source="ICS")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--analyse", action="store_true")
    ap.add_argument("--max", type=int, default=400)
    a = ap.parse_args()

    data = open(a.pcap, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    pkts = rdpcap(a.pcap)
    lines, protos = [], {}
    base = 1000000000
    for i, pkt in enumerate(pkts[:a.max]):
        f = decode_packet(pkt)
        if not f or "protocol" not in f:
            continue
        ts = __import__("datetime").datetime.utcfromtimestamp(base + i).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines.append(to_line(ts, f))
        protos[f["protocol"]] = protos.get(f["protocol"], 0) + 1

    print(f"# {os.path.basename(a.pcap)}  sha256={sha[:16]}…  packets={len(pkts)}  decoded={len(lines)}")
    print(f"# protocols: {protos}")
    for ln in lines[:6]:
        print("  " + ln)

    if a.analyse:
        here = os.path.dirname(os.path.abspath(__file__))
        sys.path.insert(0, os.path.join(here, "..", "..", "backend"))
        from app import nerve_config, data as D, engine
        nerve_config.load(); D.apply_config()
        text = "\n".join(lines)
        ev, bad = engine.parse(text)
        res = engine.analyse(text)
        canon = {}
        for e in ev:
            p = e["f"].get("proto")
            if p:
                canon.setdefault(p, set()).add(e["f"].get("fclass"))
        print(f"# normalized: {len(ev)} events, {len(bad)} unparsed; proto/fclass: "
              + ", ".join(f"{p}:{sorted(c, key=lambda x: str(x))}" for p, c in canon.items()))
        fired = sorted({x["rule"]["id"] for x in res["alerts"]})
        print(f"# detections ({len(fired)}): {fired}")
    return sha


if __name__ == "__main__":
    main()
