# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Canonical OT wire decoder: a scapy packet -> real decoder field names
(protocol=, function_code=, service=, …) that config/engine/field_map.yaml
normalizes. Shared by the NERVE-PS passive sensor (app.sensor) and the PCAP
validation harness (samples/validation/decode_pcap.py), so both decode identically.

scapy is imported lazily so importing this module never hard-fails when scapy is
absent (only the decode path needs it).
"""
from __future__ import annotations

# L4 port -> protocol
PORT = {502: "ModbusTCP", 102: "S7COMM", 44818: "EtherNet/IP", 2222: "EtherNet/IP",
        4840: "OPC UA", 20000: "DNP3", 2404: "IEC 60870-5-104", 47808: "BACnet/IP",
        5094: "HART-IP", 1883: "MQTT", 5007: "MELSEC MC", 9600: "Omron FINS"}
# L2 ethertype -> protocol
ETH = {0x88B8: "IEC 61850 GOOSE", 0x88BA: "IEC 61850 SV", 0x88A4: "EtherCAT",
       0x8892: "PROFINET", 0x88AB: "Ethernet POWERLINK"}
S7_FUNC = {0x04: "read_var", 0x05: "write_var", 0x1a: "download", 0x1b: "download",
           0x1d: "upload", 0x28: "plc_control", 0x29: "plc_stop", 0xf0: "setup_comm"}
DNP3_FUNC = {n: str(n) for n in (0, 1, 2, 3, 4, 5, 13, 14, 18, 20, 21, 23, 31)}


def _payload(pkt):
    from scapy.all import TCP, UDP
    for layer in (TCP, UDP):
        if pkt.haslayer(layer):
            return bytes(pkt[layer].payload)
    return b""


def decode_packet(pkt) -> dict | None:
    """Decode one scapy packet into a real-decoder field dict, or None if not OT."""
    from scapy.all import Ether, IP, TCP, UDP, Dot1Q
    f = {}
    if pkt.haslayer(IP):
        f["src"], f["dst"] = pkt[IP].src, pkt[IP].dst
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
            elif et == 0x88AB:
                f["service"] = "preq"
            return f
    if not (pkt.haslayer(TCP) or pkt.haslayer(UDP)):
        return f or None
    l4 = pkt[TCP] if pkt.haslayer(TCP) else pkt[UDP]
    proto = PORT.get(l4.dport) or PORT.get(l4.sport)
    if not proto:
        return None
    f["protocol"] = proto
    pay = _payload(pkt)
    if proto == "ModbusTCP" and len(pay) >= 8:
        f["transaction_id"] = int.from_bytes(pay[0:2], "big")
        f["unit_id"] = pay[6]
        f["function_code"] = pay[7]
        if pay[7] in (1, 2, 3, 4, 5, 6, 15, 16) and len(pay) >= 10:
            f["start_address"] = int.from_bytes(pay[8:10], "big")
        if pay[7] in (3, 4, 15, 16) and len(pay) >= 12:
            f["register_count"] = int.from_bytes(pay[10:12], "big")
    elif proto == "S7COMM":
        if len(pay) >= 8 and pay[0] == 0x03:
            s7 = pay[7:]
            if s7[:1] == b"\x32":
                f["rosctr"] = {1: "Job", 2: "Ack", 3: "AckData", 7: "Userdata"}.get(s7[1], s7[1])
                hlen = 12 if s7[1] in (2, 3) else 10
                if len(s7) > hlen:
                    f["function"] = S7_FUNC.get(s7[hlen], f"0x{s7[hlen]:02x}")
            elif len(pay) > 20:
                f["protocol"] = "IEC 61850 MMS"
                if b"\xa1" in pay[7:40]:
                    f["service"] = "read"
            else:
                return None
        else:
            return None
    elif proto == "DNP3" and len(pay) >= 14 and pay[0] == 0x05 and pay[1] == 0x64:
        f["function_code"] = DNP3_FUNC.get(pay[12], str(pay[12]))
    elif proto == "IEC 60870-5-104" and len(pay) >= 7 and pay[0] == 0x68:
        if (pay[2] & 0x01) == 0:
            f["function_code"] = pay[6]
    elif proto == "EtherNet/IP" and len(pay) >= 2:
        cmd = int.from_bytes(pay[0:2], "little")
        f["command"] = {0x0065: "RegisterSession", 0x006F: "SendRRData",
                        0x0070: "SendUnitData", 0x0063: "ListIdentity"}.get(cmd, f"0x{cmd:04x}")
    return f


def to_line(ts: str, f: dict, source: str = "ICS") -> str:
    """Render a decoded field dict as a RAT Flea Cortex native telemetry line."""
    parts = []
    for k, v in f.items():
        if v is None:
            continue
        v = str(v)
        parts.append(f'{k}="{v}"' if " " in v else f"{k}={v}")
    return f"{ts} {source} {' '.join(parts)}"
