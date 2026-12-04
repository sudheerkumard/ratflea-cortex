#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Batch PCAP decode-and-validate. Walks a directory of real OT captures, decodes
each to RAT Flea Cortex normalized telemetry, runs the engine, and writes a provenance +
result manifest (sha256, protocol, decode status, detections) — METADATA ONLY, no
packet payloads and no captures are copied into the repo.

Usage:
  python3 -I samples/validation/run_pcap_validation.py <pcap_dir> --source <url/name> [--out report.md]
"""
import argparse
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import decode_pcap as D  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "backend"))
from app import nerve_config, data, engine  # noqa: E402

from scapy.all import rdpcap  # noqa: E402


def decode_file(path):
    raw = open(path, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    try:
        pkts = rdpcap(path)
    except Exception as e:
        return {"sha": sha, "status": "unreadable", "err": str(e)[:60], "lines": [], "protos": {}}
    lines, protos = [], {}
    for i, pkt in enumerate(pkts[:600]):
        f = D.decode_packet(pkt)
        if not f or "protocol" not in f:
            continue
        ts = __import__("datetime").datetime.utcfromtimestamp(1000000000 + i).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines.append(D.to_line(ts, f))
        protos[f["protocol"]] = protos.get(f["protocol"], 0) + 1
    status = "decoded" if lines else ("no_app_pdu" if len(pkts) else "empty")
    return {"sha": sha, "status": status, "packets": len(pkts), "lines": lines, "protos": protos}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap_dir")
    ap.add_argument("--source", default="(unspecified)")
    ap.add_argument("--out", default=os.path.join(HERE, "PCAP_VALIDATION_REPORT.md"))
    a = ap.parse_args()
    nerve_config.load(); data.apply_config()

    files = []
    for root, _, fns in os.walk(a.pcap_dir):
        for fn in sorted(fns):
            if fn.lower().endswith((".pcap", ".pcapng")):
                files.append(os.path.join(root, fn))
    files.sort()

    rows, tot_pkts, tot_dec, tot_fired = [], 0, 0, 0
    for path in files:
        r = decode_file(path)
        canon_protos, fclasses, fired = set(), set(), []
        if r["lines"]:
            ev, bad = engine.parse("\n".join(r["lines"]))
            for e in ev:
                if e["f"].get("proto"):
                    canon_protos.add(e["f"]["proto"])
                if e["f"].get("fclass"):
                    fclasses.add(e["f"]["fclass"])
            fired = sorted({x["rule"]["id"] for x in engine.analyse("\n".join(r["lines"]))["alerts"]})
            tot_dec += len(r["lines"])
            tot_fired += len(fired)
        tot_pkts += r.get("packets", 0)
        rows.append({"file": os.path.relpath(path, a.pcap_dir), "sha": r["sha"][:16],
                     "status": r["status"], "packets": r.get("packets", 0),
                     "decoded": len(r["lines"]), "protos": ",".join(sorted(canon_protos)) or "-",
                     "fclass": ",".join(sorted(fclasses)) or "-",
                     "fired": " ".join(fired) if fired else "-"})

    decoded_files = sum(1 for x in rows if x["decoded"])
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write("# RAT Flea Cortex — real PCAP decode-and-validate report\n\n")
        fh.write("> Copyright 2026 Sudheer Kumar. Apache-2.0 (see LICENSE).\n\n")
        fh.write(f"**Source corpus:** {a.source}  \n")
        fh.write("**What this is:** each row is a REAL capture decoded to RAT Flea Cortex normalized telemetry and "
                 "run through the engine. This records metadata (sha256, protocol, decode status, detections) "
                 "only — **no packet payloads and no captures are stored in this repository** "
                 "(see `samples/PROVENANCE.md`).\n\n")
        fh.write(f"**Totals:** {len(files)} captures · {decoded_files} decoded to app-layer · "
                 f"{tot_pkts} packets · {tot_dec} RAT Flea Cortex events · {tot_fired} detections.\n\n")
        fh.write("| Capture | sha256 (16) | status | pkts | events | protocol(s) | fclass | detections |\n")
        fh.write("|---|---|---|---|---|---|---|---|\n")
        for x in rows:
            fh.write(f"| {x['file']} | `{x['sha']}` | {x['status']} | {x['packets']} | {x['decoded']} "
                     f"| {x['protos']} | {x['fclass']} | {x['fired']} |\n")
    print(f"wrote {a.out}: {len(files)} captures, {decoded_files} decoded, {tot_fired} total detections")
    # concise stdout summary
    for x in rows:
        if x["decoded"]:
            print(f"  {x['file']:52s} {x['protos']:10s} {x['fclass']:20s} -> {x['fired'][:60]}")


if __name__ == "__main__":
    main()
