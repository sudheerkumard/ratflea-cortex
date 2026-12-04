# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Third-party sensor adapters — ingest alerts from other OT/IoT sensors and
normalise them into RAT Flea Cortex telemetry so the RAT Flea Cortex engine re-detects, correlates
and scores them alongside native passive collection. This is what makes RAT Flea Cortex
sensor-agnostic: a site that already runs Nozomi, Claroty or Dragos keeps those
probes and feeds them into RAT Flea Cortex for unified SIEM + SOAR.

Supported inputs:
  nozomi   - Nozomi Guardian/Vantage alert JSON
  claroty  - Claroty CTD / xDome alert JSON
  dragos   - Dragos Platform notification JSON
  cef      - ArcSight CEF line (many sensors emit this)
  generic  - already-RAT Flea Cortex-shaped fields, or {source, ...}

normalize(vendor, payload) -> [raw RAT Flea Cortex log line, ...]
The lines use the same grammar as native collection, so they flow through
engine.parse()/detect() unchanged. Each carries feed=<vendor> provenance.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

# industrial protocol -> RAT Flea Cortex source + canonical protocol token
_PROTO = {
    "modbus": "modbus", "modbus/tcp": "modbus", "mbtcp": "modbus",
    "s7": "s7comm", "s7comm": "s7comm", "s7-1500": "s7comm", "s7-300": "s7comm",
    "dnp3": "dnp3",
    "iec104": "iec104", "iec-104": "iec104", "iec 60870-5-104": "iec104", "104": "iec104",
    "iec61850": "goose", "iec-61850": "goose", "goose": "goose", "mms": "goose",
    "opcua": "opcua", "opc-ua": "opcua", "opc ua": "opcua",
    "enip": "enipcip", "ethernet/ip": "enipcip", "cip": "enipcip", "enipcip": "enipcip",
    "profinet": "profinet", "bacnet": "bacnet",
    "tristation": "tristation", "trisis": "tristation", "triconex": "tristation",
    "mqtt": "mqtt",
}
_FUNC = {
    "write": "write", "write_register": "write", "write_multiple": "write", "force": "write", "set": "write",
    "download": "download", "program_download": "download", "logic_download": "download", "upload_logic": "download",
    "cpu_stop": "cpu_stop", "stop": "cpu_stop", "halt": "cpu_stop",
    "mode_change": "mode_change", "firmware": "firmware_update", "firmware_update": "firmware_update",
    "cold_restart": "cold_restart", "restart": "cold_restart", "reboot": "cold_restart",
    "single_command": "single_command", "double_command": "double_command",
    "breaker_open": "breaker_open", "breaker_close": "breaker_close",
    "read": "read", "device_id": "device_id", "identify": "device_id",
    "general_interrogation": "general_interrogation", "interrogation": "interrogation",
    "program_change": "program_change", "method": "method",
}
_ICS_PROTOS = {"modbus", "s7comm", "dnp3", "iec104", "goose", "opcua", "enipcip", "profinet", "bacnet", "tristation"}


def _now_ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ts(v) -> str:
    if v and re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", str(v)):
        return str(v)
    if v:
        try:
            return datetime.fromisoformat(str(v).replace("Z", "+00:00")).astimezone(
                timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, TypeError):
            pass
    return _now_ts()


def _pick(d: dict, *keys, default=None):
    for k in keys:
        if isinstance(d, dict) and d.get(k) not in (None, "", {}):
            return d[k]
    return default


def _proto(v):
    return _PROTO.get(str(v or "").strip().lower())


def _func(v):
    return _FUNC.get(str(v or "").strip().lower(), str(v or "").strip().lower() or None)


def _line(ts: str, source: str, feed: str, **fields) -> str:
    parts = [ts, source]
    for k, val in fields.items():
        if val not in (None, "", {}):
            parts.append(f"{k}={val}")
    parts.append(f"feed={feed}")
    return " ".join(str(p) for p in parts)


def _build(vendor, ts, proto, src, dst, func, extra: dict) -> str | None:
    """Turn normalised fields into a RAT Flea Cortex line on the right source."""
    cp = _proto(proto)
    if cp in _ICS_PROTOS:
        return _line(ts, "ICS", vendor, proto=cp, src=src, dst=dst, func=_func(func),
                     register=extra.get("register"), point=extra.get("point"),
                     block=extra.get("block"), count=extra.get("count"),
                     module=extra.get("module"), node=extra.get("node"),
                     publisher=extra.get("publisher"), stnum_jump=extra.get("stnum_jump"))
    if cp == "mqtt":
        return _line(ts, "MQTT", vendor, src=src, dst=dst, topic=extra.get("topic"),
                     broker=extra.get("broker") or "unknown", count=extra.get("count"))
    # IoT / device-level alert with no industrial protocol
    alert = extra.get("alert") or extra.get("name")
    if alert:
        return _line(ts, "IOT", vendor, host=(dst or extra.get("host")),
                     alert=_iot_alert(alert), src_ip=src)
    return None


def _iot_alert(text: str) -> str:
    t = str(text).lower()
    if "default" in t and "cred" in t:
        return "default_credentials"
    if "botnet" in t or "mirai" in t:
        return "botnet_scan"
    if "ddos" in t or "denial" in t:
        return "ddos"
    return re.sub(r"[^a-z0-9]+", "_", t).strip("_")[:40] or "alert"


# --------------------------------------------------------------------------- vendors
def _from_nozomi(p: dict) -> list:
    props = _pick(p, "properties", "props", default={}) or {}
    return _one(
        vendor="nozomi",
        ts=_ts(_pick(p, "time", "timestamp", "created_at")),
        proto=_pick(p, "protocol", "proto"),
        src=_pick(p, "src_ip", "src", "source_ip"),
        dst=_pick(p, "dst_ip", "dst", "dest_ip"),
        func=_pick(props, "function", "func") or _pick(p, "function"),
        extra={**props, "name": _pick(p, "name", "type_id")})


def _from_claroty(p: dict) -> list:
    params = _pick(p, "params", "parameters", default={}) or {}
    s = _pick(p, "source", "source_asset", default={}) or {}
    d = _pick(p, "destination", "destination_asset", default={}) or {}
    return _one(
        vendor="claroty",
        ts=_ts(_pick(p, "timestamp", "time")),
        proto=_pick(p, "protocol", "proto"),
        src=_pick(s, "ip", "address") if isinstance(s, dict) else s,
        dst=_pick(d, "ip", "address") if isinstance(d, dict) else d,
        func=_pick(params, "operation", "function", "action"),
        extra={**params, "name": _pick(p, "title", "alert_type", "description")})


def _from_dragos(p: dict) -> list:
    meta = _pick(p, "metadata", "meta", default={}) or {}
    return _one(
        vendor="dragos",
        ts=_ts(_pick(p, "occurred_at", "time", "timestamp")),
        proto=_pick(p, "protocol", "proto"),
        src=_pick(p, "src", "src_ip", "source"),
        dst=_pick(p, "dst", "dst_ip", "destination"),
        func=_pick(meta, "function", "func"),
        extra={**meta, "name": _pick(p, "summary", "content", "type")})


def _from_cef(line: str) -> list:
    # CEF:0|Vendor|Product|Ver|SigID|Name|Severity|ext...
    m = re.match(r"CEF:\d+\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|([^|]*)\|[^|]*\|(.*)$", line.strip())
    if not m:
        return []
    name, ext = m.group(1), m.group(2)
    kv = dict(re.findall(r"(\w+)=((?:[^=]|=(?!\w+=))*?)(?=\s+\w+=|$)", ext))
    proto = kv.get("proto") or kv.get("app") or kv.get("cs1")
    func = kv.get("cs2") or kv.get("act") or kv.get("deviceCustomString2")
    return _one(vendor="cef", ts=_ts(kv.get("rt") or kv.get("end")), proto=proto,
                src=kv.get("src") or kv.get("sourceAddress"),
                dst=kv.get("dst") or kv.get("destinationAddress"),
                func=func, extra={**kv, "name": name})


def _from_generic(p) -> list:
    if isinstance(p, str):
        return [p] if p.strip() else []
    if isinstance(p, dict) and p.get("source"):      # already RAT Flea Cortex-shaped
        f = {k: v for k, v in p.items() if k not in ("source", "ts", "time")}
        return [_line(_ts(p.get("ts") or p.get("time")), p["source"], "generic", **f)]
    return _one(vendor="generic", ts=_ts(_pick(p, "ts", "time")),
                proto=_pick(p, "protocol", "proto"), src=_pick(p, "src", "src_ip"),
                dst=_pick(p, "dst", "dst_ip"), func=_pick(p, "func", "function"),
                extra=p if isinstance(p, dict) else {})


def _one(vendor, ts, proto, src, dst, func, extra) -> list:
    ln = _build(vendor, ts, proto, src, dst, func, extra or {})
    return [ln] if ln else []


_VENDORS = {
    "nozomi": _from_nozomi, "claroty": _from_claroty, "dragos": _from_dragos,
    "cef": lambda p: _from_cef(p if isinstance(p, str) else p.get("raw", "")),
    "generic": _from_generic,
}
SUPPORTED = sorted(_VENDORS)


def normalize(vendor: str, payload) -> list:
    """Normalise a third-party sensor payload into RAT Flea Cortex log lines.

    `payload` may be a dict, a list of dicts, or a raw string (CEF/syslog).
    Returns a list of RAT Flea Cortex raw log lines (possibly empty).
    """
    fn = _VENDORS.get((vendor or "").strip().lower())
    if not fn:
        raise ValueError(f"unknown adapter '{vendor}'; supported: {SUPPORTED}")
    items = payload if isinstance(payload, list) else [payload]
    lines: list = []
    for item in items:
        try:
            lines.extend(fn(item))
        except Exception:  # one bad record never drops the batch
            continue
    return [l for l in lines if l]
