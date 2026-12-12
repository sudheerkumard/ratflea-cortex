# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — asset inventory (live, discovered from telemetry).

The keystone that makes a fresh install real: instead of an empty inventory, the
platform *builds* its asset list from the telemetry it sees — hostnames, IPs, the
protocols each endpoint speaks, and the Purdue zone/level inferred from the
configured subnet map. On the demo/showcase it returns the curated inventory; on a
real deployment it returns what was actually observed on the wire. Every engine and
the asset API read through here, so detections, Early Warning, RBA, attack paths and
segmentation all run on the *real* assets, not a demo list.
"""
from __future__ import annotations
import ipaddress
import os
from typing import Any

from . import assetintel, data, segmentation


def _seed_demo() -> bool:
    env = os.environ.get("NERVE_SEED_DEMO")
    if env is not None:
        return env.strip().lower() in ("1", "true", "yes", "on")
    try:
        from . import nerve_config
        cfg = (nerve_config.INGESTION or {}).get("seed_demo")
        if cfg is not None:
            return bool(cfg)
        from . import editions
        return editions.is_enterprise()
    except Exception:
        return True


def _is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast)
    except (ValueError, TypeError):
        return False


_ROLE_CRIT = [  # role keyword -> (default crit, default level hint)
    ("safety", 5), ("sis", 5), ("plc", 5), ("rtu", 5), ("controller", 4),
    ("hmi", 5), ("historian", 3), ("engineering", 4), ("gateway", 3),
    ("jump", 3), ("camera", 2), ("server", 3), ("workstation", 3),
]


def _crit_for(role: str, level) -> int:
    r = (role or "").lower()
    for kw, c in _ROLE_CRIT:
        if kw in r:
            return c
    # fall back to Purdue level: closer to the process = more critical
    try:
        lv = float(level)
    except (TypeError, ValueError):
        return 2
    return 5 if lv <= 1 else 3 if lv <= 2.5 else 2


def discover(result: Any = None) -> list[dict]:
    """Build an asset inventory from the analyzed telemetry."""
    pol = segmentation._policy() or {}
    subnets = pol.get("subnets", []) or []
    levels = pol.get("purdue_levels", {}) or {}
    found: dict[str, dict] = {}

    def touch(name: str, ip: str | None, role: str, vendor: str, proto: str, ts, peer_public: bool):
        key = name or ip
        if not key:
            return
        rec = found.get(key)
        if not rec:
            zone = segmentation._zone_of_ip(ip, subnets) if ip else None
            level = levels.get(zone) if zone else None
            rec = found[key] = {
                "name": name or ip, "ip": ip or "", "zone": zone or "Unknown",
                "level": level if level is not None else 3, "role": role or "", "vendor": vendor or "",
                "protocols": set(), "first_seen": ts, "last_seen": ts,
                "exposed": 0, "kev": 0, "cves": 0, "events": 0, "owner": "OT",
                "discovered": True,
            }
        if role and not rec["role"]:
            rec["role"] = role
        if vendor and not rec["vendor"]:
            rec["vendor"] = vendor
        if proto:
            rec["protocols"].add(proto)
        if ts:
            rec["last_seen"] = ts
        rec["events"] += 1
        if _is_public(ip or "") or peer_public:
            rec["exposed"] = 1

    for e in (result or {}).get("events", []):
        f = e.get("f", {}) or {}
        ts = e.get("ts")
        proto = (e.get("source") or f.get("proto") or "").strip()
        src_ip = f.get("src") or f.get("src_ip")
        dst_ip = f.get("dst") or f.get("asset") or f.get("dst_ip")
        sa, da = e.get("srcAsset") or {}, e.get("dstAsset") or {}
        src_pub, dst_pub = _is_public(src_ip or ""), _is_public(dst_ip or "")
        # source endpoint
        touch(sa.get("name") or f.get("src_host") or (src_ip if not src_pub else ""),
              sa.get("ip") or (src_ip if not src_pub else None),
              sa.get("role") or f.get("src_role", ""), sa.get("vendor") or f.get("src_vendor", ""),
              proto, ts, dst_pub)
        # destination endpoint (richer: engine resolves dst_role/dst_vendor)
        touch(da.get("name") or f.get("target") or f.get("dst_host") or (dst_ip if not dst_pub else ""),
              da.get("ip") or (dst_ip if not dst_pub else None),
              da.get("role") or f.get("dst_role", ""), da.get("vendor") or f.get("dst_vendor", ""),
              proto, ts, src_pub)

    out = []
    for rec in found.values():
        rec["protocols"] = sorted(rec["protocols"])
        rec["crit"] = _crit_for(rec["role"], rec["level"])
        out.append(rec)
    assetintel.enrich_all(out)        # passive asset intelligence: vendor/type/role/level + confidence
    for rec in out:                   # crit may improve once intelligence filled the role
        rec["crit"] = _crit_for(rec["role"], rec["level"])
    out.sort(key=lambda a: (a.get("crit", 0), a.get("events", 0)), reverse=True)
    return out


def current(result: Any = None) -> list[dict]:
    """The inventory every engine and the asset API reads.

    Demo/showcase → the curated inventory. Real deployment → discovered from telemetry.
    """
    if _seed_demo():
        return data.ASSETS
    return discover(result)


def summary(result: Any = None) -> dict:
    inv = current(result)
    return {
        "assets": len(inv),
        "discovered": sum(1 for a in inv if a.get("discovered")),
        "exposed": sum(1 for a in inv if a.get("exposed")),
        "by_zone": _count(inv, "zone"),
        "by_device_type": _count([a for a in inv if a.get("device_type")], "device_type"),
        "identification": assetintel.coverage(inv),
        "source": "demo" if _seed_demo() else "telemetry-discovered",
    }


def _count(inv: list[dict], key: str) -> dict:
    out: dict[str, int] = {}
    for a in inv:
        out[str(a.get(key, "?"))] = out.get(str(a.get(key, "?")), 0) + 1
    return out
