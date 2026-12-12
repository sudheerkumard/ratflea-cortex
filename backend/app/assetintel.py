# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — passive asset intelligence (enrichment).

Deepens the discovered inventory without ever touching the network. Every signal here
comes from telemetry the sensor already saw, so it is safe in the most sensitive OT
environments (no active probing, no scanning):

* **Device type / role** from protocol fingerprint — what a device *speaks* strongly
  implies what it *is* (Modbus/S7 server → controller; DNP3/IEC-104 → RTU/IED; GOOSE/SV →
  protection relay; OPC-UA server → SCADA/historian; BACnet → BMS controller; MQTT → IIoT).
* **Vendor** from proprietary protocols (S7→Siemens, MELSEC→Mitsubishi, FINS→Omron — these
  are reliable), plus an operator-extensible **OUI** (MAC-prefix) lookup for L2 traffic.
* **Purdue level hint** from device type when the subnet map didn't resolve one.

Each enriched attribute carries a **confidence** and an **evidence** trail, and enrichment
**never overwrites** a value the engine already resolved at higher confidence — it only
fills blanks and records how it knows. This is honest asset *intelligence*, not a guess
presented as fact. For the full IEEE vendor set, drop the registry at
``config/assetintel/oui.csv`` (prefix,vendor); a small confident starter set ships in-code.
"""
from __future__ import annotations

import csv
import os
import re
from functools import lru_cache

# protocol keyword -> (device_type, role, vendor_hint|None, vendor_conf, level_hint, dt_conf)
# vendor_hint is only set where the protocol is proprietary enough to imply a vendor.
_PROTO = [
    ("s7",            ("PLC", "controller", "Siemens", 0.9, 1, 0.9)),
    ("profinet",      ("PLC / IO", "controller", "Siemens", 0.55, 1, 0.8)),
    ("melsec",        ("PLC", "controller", "Mitsubishi Electric", 0.9, 1, 0.9)),
    ("fins",          ("PLC", "controller", "Omron", 0.9, 1, 0.9)),
    ("ethercat",      ("Motion / IO controller", "controller", "Beckhoff", 0.5, 1, 0.8)),
    ("ethernet/ip",   ("PLC / controller", "controller", None, 0.0, 1, 0.8)),
    ("enip",          ("PLC / controller", "controller", None, 0.0, 1, 0.8)),
    ("cip",           ("PLC / controller", "controller", None, 0.0, 1, 0.75)),
    ("modbus",        ("PLC / controller", "controller", None, 0.0, 1, 0.7)),
    ("dnp3",          ("RTU / IED", "rtu", None, 0.0, 1, 0.85)),
    ("60870",         ("RTU / IED", "rtu", None, 0.0, 1, 0.85)),
    ("iec104",        ("RTU / IED", "rtu", None, 0.0, 1, 0.85)),
    ("goose",         ("Protection relay / IED", "ied", None, 0.0, 0, 0.9)),
    ("sv",            ("Protection relay / IED", "ied", None, 0.0, 0, 0.85)),
    ("mms",           ("Substation IED / gateway", "ied", None, 0.0, 1, 0.8)),
    ("61850",         ("Substation IED", "ied", None, 0.0, 1, 0.8)),
    ("opc",           ("SCADA / historian", "historian", None, 0.0, 2, 0.75)),
    ("bacnet",        ("BMS controller", "building", None, 0.0, 2, 0.85)),
    ("hart",          ("Field instrument gateway", "gateway", None, 0.0, 1, 0.8)),
    ("mqtt",          ("IIoT device / broker", "iiot", None, 0.0, 3, 0.7)),
    ("coap",          ("IIoT device", "iiot", None, 0.0, 3, 0.7)),
    ("powerlink",     ("Motion / IO controller", "controller", None, 0.0, 1, 0.75)),
]

# Confident OUI starter set (extend via config/assetintel/oui.csv with the IEEE registry).
_OUI_SEED = {
    "001B1B": "Siemens", "000E8C": "Siemens", "208756": "Siemens",
    "0000BC": "Rockwell Automation", "0080F4": "Schneider Electric (Telemecanique)",
    "0090E8": "Moxa", "008063": "Hirschmann (Belden)", "000105": "Beckhoff",
    "00A045": "Phoenix Contact",
}


@lru_cache(maxsize=1)
def _oui_table() -> dict:
    table = dict(_OUI_SEED)
    path = os.environ.get("NERVE_OUI_FILE") or os.path.join(
        os.environ.get("NERVE_CONFIG_DIR", "config"), "assetintel", "oui.csv")
    try:
        with open(path, newline="") as fh:
            for row in csv.reader(fh):
                if len(row) >= 2 and row[0].strip():
                    table[_norm_oui(row[0])] = row[1].strip()
    except (FileNotFoundError, OSError):
        pass
    return table


def _norm_oui(mac: str) -> str:
    hexs = re.sub(r"[^0-9A-Fa-f]", "", str(mac or "")).upper()
    return hexs[:6]


def vendor_from_mac(mac: str) -> str | None:
    if not mac or ":" not in str(mac):
        return None
    pfx = _norm_oui(mac)
    return _oui_table().get(pfx) if len(pfx) == 6 else None


def _proto_profile(protocols) -> dict | None:
    """Best device-type/vendor fingerprint across the protocols an asset speaks."""
    best = None
    for p in protocols or []:
        pl = str(p).lower()
        for kw, prof in _PROTO:
            if kw in pl:
                dt, role, vh, vc, lv, dtc = prof
                if best is None or dtc > best["dt_conf"]:
                    best = {"device_type": dt, "role": role, "vendor_hint": vh,
                            "vendor_conf": vc, "level_hint": lv, "dt_conf": dtc, "via": pl}
    return best


def enrich(asset: dict) -> dict:
    """Return the asset with device_type / vendor / role / level filled from passive
    intelligence where blank, plus confidence + evidence. Non-destructive."""
    ev = list(asset.get("intel_evidence", []))
    conf = dict(asset.get("intel_confidence", {}))

    # 1) OUI vendor (only when the asset's id/ip is actually a MAC)
    if not asset.get("vendor"):
        mac = asset.get("mac") or (asset.get("ip") if ":" in str(asset.get("ip", "")) else "") \
            or (asset.get("name") if ":" in str(asset.get("name", "")) else "")
        v = vendor_from_mac(mac)
        if v:
            asset["vendor"] = v
            conf["vendor"] = 0.85
            ev.append(f"vendor={v} from OUI {_norm_oui(mac)}")

    # 2) protocol fingerprint -> device_type / role / vendor hint / level
    prof = _proto_profile(asset.get("protocols"))
    if prof:
        if not asset.get("device_type"):
            asset["device_type"] = prof["device_type"]
            conf["device_type"] = prof["dt_conf"]
            ev.append(f"device_type={prof['device_type']} from protocol {prof['via']}")
        if not asset.get("role"):
            asset["role"] = prof["role"]
            conf["role"] = prof["dt_conf"]
            ev.append(f"role={prof['role']} from protocol {prof['via']}")
        if not asset.get("vendor") and prof["vendor_hint"] and prof["vendor_conf"] >= 0.8:
            asset["vendor"] = prof["vendor_hint"]
            conf["vendor"] = prof["vendor_conf"]
            ev.append(f"vendor={prof['vendor_hint']} from proprietary protocol {prof['via']}")
        # fill a Purdue level only if it looks like the discover() default (3) or missing
        if asset.get("level") in (None, 3) and prof["level_hint"] is not None:
            asset["level"] = prof["level_hint"]
            conf["level"] = round(prof["dt_conf"] * 0.8, 2)
            ev.append(f"purdue~L{prof['level_hint']} from device type")

    if ev:
        asset["intel_evidence"] = ev
        asset["intel_confidence"] = conf
        # overall: mean of what we inferred (0 when nothing)
        asset["intel_score"] = round(sum(conf.values()) / len(conf), 2) if conf else 0.0
    return asset


def enrich_all(assets: list) -> list:
    return [enrich(a) for a in (assets or [])]


def coverage(assets: list) -> dict:
    """How complete the inventory's identity attributes are — a real quality metric."""
    n = len(assets) or 1
    return {
        "assets": len(assets),
        "with_vendor": sum(1 for a in assets if a.get("vendor")),
        "with_device_type": sum(1 for a in assets if a.get("device_type")),
        "with_role": sum(1 for a in assets if a.get("role")),
        "identified_pct": round(100 * sum(1 for a in assets
                                          if a.get("vendor") and a.get("device_type")) / n, 1),
    }
