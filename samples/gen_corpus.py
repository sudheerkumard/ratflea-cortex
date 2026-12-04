#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — deterministic telemetry corpus generator.

Produces a REPRESENTATIVE (synthetic) corpus for demos, tests, threshold
calibration and baseline seeding:

  samples/normal/baseline_window.log   — a ~15-minute normal baseline window,
                                          all protocols interleaved, realistic cadences
  samples/normal/<proto>.log           — the same, split per protocol
  samples/attacks/<name>.log           — labeled attack traces

These are synthetic traces built from the demo asset inventory. In a real
deployment the baseline window is learned from LIVE telemetry during onboarding
(see docs/BASELINING.md); nothing here is a shipped "known-good" for a customer.

Field names follow the normalized schema in docs/TELEMETRY_SCHEMA.md.
Run: python3 samples/gen_corpus.py
"""
import os
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
T0 = datetime(2026, 10, 25, 9, 0, 0, tzinfo=timezone.utc)   # baseline window start


def ts(sec):
    return (T0 + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ")


def line(sec, source, **kv):
    body = " ".join(f"{k}={v}" for k, v in kv.items())
    return (sec, f"{ts(sec)} {source} {body}")


# ---- assets (name, ip, vendor) used as realistic endpoints ----
HMI = "10.40.2.30"       # HMI-01 (Wonderware) — polling master / operator
HIST = "10.30.0.20"      # HIST-01 (OSIsoft PI) — historian collector
ENGWS = "10.40.2.10"     # ENG-WS-01 (Siemens TIA) — engineering (allow-listed)
SCADA = "10.40.2.30"     # SCADA front-end co-located with HMI
BLR = "10.50.1.10"       # PLC-BLR-01 (Schneider M580)
PKG = "10.50.1.21"       # PLC-PKG-02 (Siemens S7-1500)
RTU = "10.50.3.7"        # RTU-SUB-07 (SEL-3530)
SIS = "10.50.4.4"        # SIS-FG-01 (Triconex)
BMS = "10.40.6.5"        # BMS-CTRL-2 (Honeywell)


def normal_window():
    """~15 min (900 s) of normal OT traffic with realistic per-protocol cadences."""
    evs = []
    W = 900
    # Modbus: HMI/SCADA polls each PLC every 5 s (Read Holding Registers, FC3)
    for t in range(0, W, 5):
        evs.append(line(t, "ICS", proto="modbus", func=3, src=HMI, dst=BLR, register=40001, count=20))
        evs.append(line(t + 1, "ICS", proto="modbus", func=3, src=HMI, dst=PKG, register=40001, count=16))
    # Historian reads boiler block every 10 s
    for t in range(0, W, 10):
        evs.append(line(t + 2, "ICS", proto="modbus", func=3, src=HIST, dst=BLR, register=40100, count=8))
    # occasional legitimate operator setpoint write (within envelope), ~1 per 5 min
    for t in (180, 540, 870):
        evs.append(line(t, "ICS", proto="modbus", func=6, src=HMI, dst=BLR, register=40012, value=1180))
    # S7comm: HMI reads vars from the Siemens PLC every 5 s
    for t in range(0, W, 5):
        evs.append(line(t + 3, "ICS", proto="s7comm", func="read_var", src=HMI, dst=PKG, area="DB10"))
    # OPC-UA: historian subscription reads every 10 s
    for t in range(0, W, 10):
        evs.append(line(t + 4, "ICS", proto="opcua", func="read", src=HIST, dst=HMI, node="Pump1.Flow"))
    # IEC-104: RTU cyclic measured values every 15 s + SCADA general interrogation every 300 s
    for t in range(0, W, 15):
        evs.append(line(t + 5, "ICS", proto="iec104", func=36, src=RTU, dst=SCADA, point="M_ME_TF"))
    for t in range(0, W, 300):
        evs.append(line(t + 6, "ICS", proto="iec104", func=100, src=SCADA, dst=RTU, point="C_IC"))
    # DNP3: integrity poll every 30 s (Read)
    for t in range(0, W, 30):
        evs.append(line(t + 7, "ICS", proto="dnp3", func=1, src=SCADA, dst=RTU, obj="class0"))
    # GOOSE: substation IED heartbeat every 2 s (publish, steady stNum)
    for t in range(0, W, 2):
        evs.append(line(t, "ICS", proto="goose", func="publish", src=RTU, dst="224.0.1.100", publisher=RTU, stnum=7))
    # BACnet: BMS periodic ReadProperty every 20 s
    for t in range(0, W, 20):
        evs.append(line(t + 8, "ICS", proto="bacnet", func="read_property", src=BMS, dst="10.40.6.11", object="AHU-1.Temp"))
    # normal authentication: one operator shift-start login from the engineering VLAN
    evs.append(line(30, "AUTH", host="HMI-01", result="success", user="operator", src_ip=ENGWS, account_type="interactive"))
    # engineering program download DURING maintenance window would be here; none in this normal run
    evs.sort(key=lambda e: e[0])
    return [l for _, l in evs]


def per_proto(normal_lines):
    out = {}
    for l in normal_lines:
        proto = None
        for tok in l.split():
            if tok.startswith("proto="):
                proto = tok.split("=", 1)[1]
        key = proto or ("auth" if " AUTH " in l else "other")
        out.setdefault(key, []).append(l)
    return out


def attacks():
    """Labeled attack traces — each a short, self-contained incident."""
    A = {}
    # 1) Modbus enumeration scan from an unknown host (fast reads across devices)
    A["modbus_scan"] = [
        f"{ts(t)} ICS proto=modbus func=3 src=10.50.1.99 dst={d} register=0 count=125"
        for t, d in zip(range(0, 20, 2), [BLR, PKG, RTU, BLR, PKG, RTU, BLR, PKG, RTU, BLR])]
    # 2) Authentication brute force then success on the jump host
    A["auth_bruteforce"] = [
        f"{ts(t)} AUTH host=DMZ-JUMP-01 result=fail user=svc.scada src_ip=198.51.100.23"
        for t in range(0, 40, 5)] + [f"{ts(45)} AUTH host=DMZ-JUMP-01 result=success user=svc.scada src_ip=198.51.100.23"]
    # 3) Schneider UMAS write from a non-engineering host (Modicon vendor function)
    A["umas_write"] = [
        f"{ts(0)} ICS proto=modbus func=43 src=10.50.1.99 dst={BLR} object=ident",
        f"{ts(8)} ICS proto=modbus func=90 src=10.50.1.99 dst={BLR} object=UMAS_write block=logic"]
    # 4) Recon then control write (same source) — classic stage pair
    A["recon_then_write"] = [
        f"{ts(0)} ICS proto=modbus func=43 src=10.20.4.31 dst={BLR} object=ident",
        f"{ts(90)} ICS proto=modbus func=6 src=10.20.4.31 dst={BLR} register=40012 value=1650"]
    # 5) Firmware transfer then controller restart (S7)
    A["firmware_then_restart"] = [
        f"{ts(0)} ICS proto=s7comm func=firmware_update src=10.40.2.31 dst={PKG} module=CPU",
        f"{ts(120)} ICS proto=s7comm func=plc_stop src=10.40.2.31 dst={PKG}"]
    # 6) IEC-104 breaker command storm to multiple RTUs
    A["breaker_storm"] = [
        f"{ts(t)} ICS proto=iec104 func=46 src=10.60.9.9 dst={d} point=C_DC"
        for t, d in zip(range(0, 24, 3), [RTU, "10.50.3.8", "10.50.3.9", RTU, "10.50.3.8", "10.50.3.9", RTU, "10.50.3.8"])]
    # 7) Safety-system (SIS) program change then process setpoint change
    A["sis_tamper"] = [
        f"{ts(0)} ICS proto=tristation func=program_change src=10.40.2.31 dst={SIS} keyswitch=program",
        f"{ts(300)} HIST host=HIST-01 asset=PLC-BLR-01 tag=BOILER1.PRESSURE_SP old=1180 new=1550 unit=kPa by=10.40.2.31"]
    # 8) GOOSE spoof (unknown publisher, stNum jump)
    A["goose_spoof"] = [
        f"{ts(0)} ICS proto=goose func=publish src=10.50.3.250 dst=224.0.1.100 publisher=unknown stnum=4001 stnum_jump=true"]
    # 9) OPC-UA method call from an unknown client
    A["opcua_method"] = [
        f"{ts(0)} ICS proto=opcua func=method src=10.50.1.99 dst={HMI} node=Pump1.Start"]
    # 10) CIP Forward-Open flood (DoS vector)
    A["cip_forward_open_flood"] = [
        f"{ts(t)} ICS proto=enipcip func=forward_open src=10.50.1.99 dst={PKG} conn=explicit"
        for t in range(0, 25)]
    # 11) DNP3 cold restart of an outstation
    A["dnp3_cold_restart"] = [
        f"{ts(0)} ICS proto=dnp3 func=13 src=10.60.9.9 dst={RTU} obj=restart"]
    return A


def write(path, lines):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def main():
    nrm = normal_window()
    write(os.path.join(HERE, "normal", "baseline_window.log"), nrm)
    for proto, lines in per_proto(nrm).items():
        write(os.path.join(HERE, "normal", f"{proto}.log"), lines)
    for name, lines in attacks().items():
        write(os.path.join(HERE, "attacks", f"{name}.log"), lines)
    print(f"normal: {len(nrm)} lines; per-proto: {len(per_proto(nrm))}; attacks: {len(attacks())}")


if __name__ == "__main__":
    main()
