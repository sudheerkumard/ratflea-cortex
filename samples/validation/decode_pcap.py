#!/usr/bin/env python3
"""NERVE Cortex — PCAP decode-and-validate harness.

Decodes a real OT packet capture into NERVE normalized telemetry lines and (with
--analyse) runs them through the engine. This is how a real capture is validated
end-to-end: PCAP -> decoded fields -> NERVE normalization -> detections.

It extracts protocol + function from the packet (ports, L2 ethertypes, protocol
offsets; scapy dissectors for Modbus/EtherNet-IP/EtherCAT), and emits lines in the
REAL decoder field names (protocol=, function_code=, service=, …) that
config/engine/field_map.yaml normalizes.

Usage:
  python3 -I samples/validation/decode_pcap.py <file.pcap> [--analyse] [--max N]

NOTE: point this at captures you are licensed to use. NERVE ships NO third-party
captures; see samples/PROVENANCE.md.
"""
import argparse
import hashlib
import os
import sys

from scapy.all import rdpcap, Ether, IP, TCP, UDP, Dot1Q  # noqa: E402

# L4 port -> protocol
PORT = {502: "ModbusTCP", 102: "S7COMM", 44818: "EtherNet/IP", 2222: "EtherNet/IP",
        4840: "OPC UA", 20000: "DNP3", 2404: "IEC 60870-5-104", 47808: "BACnet/IP",
        5094: "HART-IP", 9600: "Omron FINS", 1883: "MQTT", 5007: "MELSEC MC"}
# L2 ethertype -> protocol
ETH = {0x88B8: "IEC 61850 GOOSE", 0x88BA: "IEC 61850 SV", 0x88A4: "EtherCAT", 0x8892: "PROFINET"}

S7_FUNC = {0x04: "read_var", 0x05: "write_var", 0x1a: "download", 0x1b: "download",
           0x1d: "upload", 0x28: "plc_control", 0x29: "plc_stop", 0xf0: "setup_comm"}
DNP3_FUNC = {0: "0", 1: "1", 2: "2", 3: "3", 4: "4", 5: "5", 13: "13", 14: "14",
             18: "18", 20: "20", 21: "21", 23: "23", 31: "31"}


def _payload(pkt):
    for layer in (TCP, UDP):
        if pkt.haslayer(layer):
            return bytes(pkt[layer].payload)
    return b""


def decode_packet(pkt):
    """Return a canonical-ish field dict (real decoder field names) or None."""
    f = {}
    if pkt.haslayer(IP):
        f["src"], f["dst"] = pkt[IP].src, pkt[IP].dst
    # L2 industrial (GOOSE/SV/EtherCAT/PROFINET), incl. VLAN-tagged
    if pkt.haslayer(Ether):
        et = pkt[Dot1Q].type if pkt.haslayer(Dot1Q) else pkt[Ether].type
        if et in ETH:
            f["protocol"] = ETH[et]
            f.setdefault("src", pkt[Ether].src)
            f.setdefault("dst", pkt[Ether].dst)
            if et == 0x88B8:
                f["service"] = "publish"
            elif et == 0x88A4:
                f["service"] = "mailbox"
            return f
    if not (pkt.haslayer(TCP) or pkt.haslayer(UDP)):
        return f or None
    l4 = pkt[TCP] if pkt.haslayer(TCP) else pkt[UDP]
    proto = PORT.get(l4.dport) or PORT.get(l4.sport)
    if not proto:
        return None
    f["protocol"] = proto
    pay = _payload(pkt)
    # Modbus: MBAP(7) + function at byte 7
    if proto == "ModbusTCP" and len(pay) >= 8:
        f["transaction_id"] = int.from_bytes(pay[0:2], "big")
        f["unit_id"] = pay[6]
        f["function_code"] = pay[7]
        if pay[7] in (3, 4, 6, 1, 2, 5, 15, 16) and len(pay) >= 10:
            f["start_address"] = int.from_bytes(pay[8:10], "big")
        if pay[7] in (3, 4, 15, 16) and len(pay) >= 12:
            f["register_count"] = int.from_bytes(pay[10:12], "big")
    # Port 102 carries S7comm (0x32 marker) and IEC-61850 MMS; disambiguate, skip COTP control
    elif proto == "S7COMM":
        if len(pay) >= 8 and pay[0] == 0x03:
            s7 = pay[7:]
            if s7[:1] == b"\x32":
                f["rosctr"] = {1: "Job", 2: "Ack", 3: "AckData", 7: "Userdata"}.get(s7[1], s7[1])
                hlen = 12 if s7[1] in (2, 3) else 10
                if len(s7) > hlen:
                    f["function"] = S7_FUNC.get(s7[hlen], f"0x{s7[hlen]:02x}")
            elif len(pay) > 20:
                f["protocol"] = "IEC 61850 MMS"   # MMS data frame on 102 (no S7 marker)
                if b"\xa1" in pay[7:40] or b"read" in pay.lower():
                    f["service"] = "read"
            else:
                return None                        # COTP CR/CC/DT control — not an app PDU
        else:
            return None
    # DNP3: 0x0564 start; application function after data-link(10)+transport(1)+appctrl(1)
    elif proto == "DNP3" and len(pay) >= 14 and pay[0] == 0x05 and pay[1] == 0x64:
        fc = pay[12] if len(pay) > 12 else None
        if fc is not None:
            f["function_code"] = DNP3_FUNC.get(fc, str(fc))
    # IEC-104: 0x68 len ctrl(4) then ASDU TypeID
    elif proto == "IEC 60870-5-104" and len(pay) >= 7 and pay[0] == 0x68:
        if (pay[2] & 0x01) == 0:          # I-format
            f["function_code"] = pay[6]
    # EtherNet/IP: encapsulation command (2) little-endian; CIP service best-effort
    elif proto == "EtherNet/IP" and len(pay) >= 2:
        cmd = int.from_bytes(pay[0:2], "little")
        f["command"] = {0x0065: "RegisterSession", 0x006F: "SendRRData",
                        0x0070: "SendUnitData", 0x0063: "ListIdentity"}.get(cmd, f"0x{cmd:04x}")
    return f


def to_line(ts, f):
    parts = []
    for k, v in f.items():
        if v is None:
            continue
        v = str(v)
        parts.append(f'{k}="{v}"' if " " in v else f"{k}={v}")
    return f"{ts} ICS {' '.join(parts)}"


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
