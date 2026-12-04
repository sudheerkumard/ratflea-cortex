#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — parser-validation dataset generator.

Builds a per-protocol regression set in the REAL field names that OT decoders and
syslog emit (function_code, start_address, register_count, rosctr, service/class/
instance, object, device/points, …) plus BSD-syslog lines — then records the
expected canonical normalization and expected detections. This is the "wire the
parser against real fields" regression suite.

Field formats are modeled on representative decoded samples across Siemens,
Schneider, Rockwell, ABB, Honeywell, Emerson, Yokogawa, Mitsubishi, GE and on
public ICS pcap corpora (Wireshark sample captures, ITI ICS-Security-Tools,
NETRESEC 4SICS/PCAP4SICS, conduitscope). The content here is synthetic (decoded
fields, not binary packets); it validates the normalization + detection path.

Run: python3 samples/validation/gen_validation.py
"""
import os
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
TS = "2026-11-16T10:{:02d}:{:02d}Z"


def t(mn, sc=0):
    return TS.format(mn, sc)


# Each protocol: list of (label, line, expect) where expect is None or a dict:
#   norm: {field: value} canonical values that must be present after normalization
#   fires_any: [rule ids] at least one of which must fire on the whole file
DATASET = {
 "modbus": [
   ("normal-read", f"{t(0,0)} ICS protocol=ModbusTCP transaction_id=1001 unit_id=1 function_code=03 start_address=40001 register_count=10 src=10.40.2.30 dst=10.50.1.10",
    {"norm": {"proto": "modbus", "func": "3", "fclass": "read", "register": "40001", "count": "10"}}),
   ("security-write", f"<132>Nov 16 10:22:10 PLC02 protocol=ModbusTCP function_code=06 src=10.9.9.9 dst=10.50.1.10 event=UNAUTHORIZED_REGISTER_WRITE severity=HIGH",
    {"norm": {"proto": "modbus", "func": "6", "fclass": "write"}, "fires_any": ["CTX-MBFC-06", "CTX-FC-03"]}),
   ("security-umas", f"{t(1,0)} ICS protocol=ModbusTCP function_code=90 src=10.9.9.9 dst=10.50.1.10 object=UMAS",
    {"norm": {"func": "90"}, "fires_any": ["CTX-SCH-01", "CTX-MBFC-90"]}),
 ],
 "s7comm": [
   ("normal-readvar", f"{t(0,0)} ICS protocol=S7COMM rosctr=Job function=\"Read Var\" rack=0 slot=1 src=10.40.2.30 dst=10.50.1.21",
    {"norm": {"proto": "s7comm", "func": "read_var", "fclass": "read"}}),
   ("security-progchange", f"<134>Nov 16 10:20:30 PLC01 device=Siemens_S7 event=PLC_PROGRAM_CHANGED user=engineering_admin src=10.9.9.9 dst=10.50.1.21 severity=WARNING",
    {"norm": {"func": "download"}, "fires_any": ["CTX-P-02", "CTX-FC-01"]}),
   ("security-stop", f"{t(1,0)} ICS protocol=S7COMM function=plc_stop src=10.9.9.9 dst=10.50.1.21",
    {"norm": {"func": "plc_stop", "fclass": "admin"}, "fires_any": ["CTX-SIE-01", "CTX-FC-02", "CTX-S7-01"]}),
 ],
 "enipcip": [
   ("normal-getattr", f"{t(0,0)} ICS protocol=EtherNet/IP command=SendRRData service=\"Get Attribute Single\" class=0x01 instance=0x01 src=10.40.2.30 dst=10.50.1.21",
    {"norm": {"proto": "enipcip", "func": "get_attribute_single", "fclass": "read"}}),
   ("security-setattr", f"{t(1,0)} ICS protocol=EtherNet/IP service=\"Set Attribute Single\" class=0x04 instance=0x01 src=10.9.9.9 dst=10.50.1.21",
    {"norm": {"func": "set_attribute_single", "fcode": "0x10", "fclass": "write"}, "fires_any": ["CTX-CPFC-01", "CTX-CIP-02", "CTX-FC-03"]}),
 ],
 "mms": [
   ("normal-read", f"{t(0,0)} ICS protocol=\"IEC 61850 MMS\" client=10.40.2.30 server=10.50.3.7 service=Read object=XCBR1.Pos.stVal",
    {"norm": {"proto": "mms", "func": "read", "fclass": "read", "object": "XCBR1.Pos.stVal"}}),
   ("security-ctlwrite", f"{t(1,0)} ICS protocol=\"IEC 61850 MMS\" service=set_data_values client=10.9.9.9 server=10.50.3.7 object=XCBR1.Pos.Oper",
    {"norm": {"func": "set_data_values", "fclass": "write"}, "fires_any": ["CTX-I61-01", "CTX-FC-03"]}),
 ],
 "iec104": [
   ("normal-interrogation", f"{t(0,0)} ICS protocol=\"IEC 60870-5-104\" function_code=100 src=10.40.2.30 dst=10.50.3.7",
    {"norm": {"proto": "iec104", "func": "100", "fclass": "recon"}}),
   ("security-command", f"{t(1,0)} ICS protocol=\"IEC 60870-5-104\" function_code=46 src=10.60.9.9 dst=10.50.3.7 point=C_DC",
    {"norm": {"func": "46", "fclass": "write"}, "fires_any": ["CTX-104FC-46", "CTX-P-06"]}),
 ],
 "dnp3": [
   ("normal-read", f"{t(0,0)} ICS protocol=DNP3 function_code=1 src=10.40.2.30 dst=10.50.3.7",
    {"norm": {"proto": "dnp3", "func": "1", "fclass": "read"}}),
   ("security-coldrestart", f"{t(1,0)} ICS protocol=DNP3 function_code=13 src=10.60.9.9 dst=10.50.3.7",
    {"norm": {"func": "13", "fclass": "admin"}, "fires_any": ["CTX-DNFC-13", "CTX-DN-01", "CTX-FC-02"]}),
 ],
 "melsec": [
   ("normal-batchread", f"{t(0,0)} ICS protocol=\"MELSEC MC\" command=\"Batch Read\" device=D100 points=10 src=10.40.2.30 dst=10.50.1.10",
    {"norm": {"proto": "melsec", "func": "batch_read", "fclass": "read", "object": "D100", "count": "10"}}),
   ("security-batchwrite", f"{t(1,0)} ICS protocol=\"MELSEC MC\" command=\"Batch Write\" device=D200 points=4 src=10.9.9.9 dst=10.50.1.10",
    {"norm": {"func": "batch_write", "fclass": "write"}, "fires_any": ["CTX-MIT-01", "CTX-FC-03"]}),
 ],
 "opcua": [
   ("normal-read", f"{t(0,0)} ICS protocol=\"OPC UA\" service=read src=10.30.0.20 dst=10.40.2.30 node_id=Pump1.Flow",
    {"norm": {"proto": "opcua", "func": "read", "fclass": "read"}}),
   ("security-method", f"{t(1,0)} ICS protocol=\"OPC UA\" service=method src=10.9.9.9 dst=10.40.2.30 node_id=Pump1.Start",
    {"norm": {"func": "method", "fclass": "write"}, "fires_any": ["CTX-UA-02", "CTX-P-09", "CTX-FC-03"]}),
 ],
 "bacnet": [
   ("normal-read", f"{t(0,0)} ICS protocol=BACnet/IP service=read_property src=10.40.6.5 dst=10.40.6.11 object=AHU-1.Temp",
    {"norm": {"proto": "bacnet", "func": "read_property", "fclass": "read"}}),
   ("security-reinit", f"{t(1,0)} ICS protocol=BACnet/IP service=reinitialize_device src=10.9.9.9 dst=10.40.6.11",
    {"norm": {"func": "reinitialize_device", "fclass": "admin"}, "fires_any": ["CTX-BAC-01", "CTX-FC-02"]}),
 ],
 "profinet": [
   ("security-dcpreset", f"{t(0,0)} ICS protocol=PROFINET service=dcp_reset src=10.9.9.9 dst=10.50.1.21",
    {"norm": {"proto": "profinet", "func": "dcp_reset", "fclass": "admin"}, "fires_any": ["CTX-PN-01", "CTX-FC-02"]}),
 ],
 "fins": [
   ("security-memwrite", f"{t(0,0)} ICS protocol=\"Omron FINS\" command=memory_write device=D50 src=10.9.9.9 dst=10.50.1.10",
    {"norm": {"proto": "fins", "func": "memory_write", "fclass": "write", "object": "D50"}, "fires_any": ["CTX-OMR-01", "CTX-PX-1", "CTX-FC-03"]}),
 ],
}


def main():
    expected = {}
    for proto, rows in DATASET.items():
        lines = [ln for _, ln, _ in rows]
        with open(os.path.join(HERE, f"{proto}.log"), "w") as fh:
            fh.write("\n".join(lines) + "\n")
        exp = []
        for i, (label, _, e) in enumerate(rows):
            if e:
                exp.append({"line": i, "label": label, **e})
        expected[proto] = exp
    with open(os.path.join(HERE, "expected.yaml"), "w") as fh:
        fh.write("# Generated by gen_validation.py — expected normalization + detections per protocol.\n")
        fh.write("# Validates RAT Flea Cortex ingests real decoder/syslog field names and fires the right rules.\n\n")
        yaml.safe_dump({"expected": expected}, fh, sort_keys=False, default_flow_style=False, width=1000)
    print(f"wrote {len(DATASET)} protocol files + expected.yaml")


if __name__ == "__main__":
    main()
