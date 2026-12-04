# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Protocol recognition catalog access — the two-tier protocol model the way CPS
vendors actually count "1,000+ protocols":

  * deep      — full function-code DPI (process variables); see config/engine/protocols.yaml
  * identify  — recognized & classified by port/ethertype/signature (name, vendor, domain, risk)
  * device profiles — fingerprintable vendor product families

The headline "recognized" number counts protocols + variants + device profiles together
(as Nozomi/Dragos do); the deep-DPI count is reported separately and honestly.

All data comes from config/engine/protocol_catalog.yaml (data.PROTOCOL_CATALOG).
"""
from __future__ import annotations

from . import data

# lazily-built port/ethertype indexes
_PORT_IDX: dict | None = None
_ETH_IDX: dict | None = None
_CAT_ID: int = 0


def _catalog() -> dict:
    return getattr(data, "PROTOCOL_CATALOG", {}) or {}


def protocols() -> list:
    return _catalog().get("protocols", []) or []


def device_profiles() -> list:
    return _catalog().get("device_profiles", []) or []


def _rebuild():
    """Index protocols by TCP/UDP port and by ethertype for O(1) identification."""
    global _PORT_IDX, _ETH_IDX, _CAT_ID
    _PORT_IDX, _ETH_IDX = {}, {}
    def _aslist(v):
        return v if isinstance(v, list) else []   # 'tcp: true' (no port) carries no index
    for p in protocols():
        ports = p.get("ports", {}) or {}
        for proto in ("tcp", "udp"):
            for v in _aslist(ports.get(proto)):
                for port in _expand(v):
                    _PORT_IDX.setdefault((proto, port), p)   # first (most specific) wins
        for et in _aslist(ports.get("l2")):
            try:
                _ETH_IDX.setdefault(int(str(et), 16), p)
            except ValueError:
                pass
    _CAT_ID = id(_catalog())


def _expand(v) -> list:
    """'34962-34964' -> [34962,34963,34964]; '502' -> [502]."""
    s = str(v)
    if "-" in s:
        try:
            a, b = s.split("-", 1)
            return list(range(int(a), int(b) + 1))
        except ValueError:
            return []
    try:
        return [int(s)]
    except ValueError:
        return []


def _ensure():
    if _PORT_IDX is None or _CAT_ID != id(_catalog()):
        _rebuild()


def identify_port(proto: str, port: int) -> dict | None:
    """Return the catalog entry for a TCP/UDP port, or None. proto in {'tcp','udp'}."""
    _ensure()
    return (_PORT_IDX or {}).get((proto, int(port)))


def identify_ethertype(ethertype: int) -> dict | None:
    _ensure()
    return (_ETH_IDX or {}).get(int(ethertype))


def summary() -> dict:
    """Honest tiered counts. Prefers the catalog's stored summary; recomputes if absent."""
    cat = _catalog()
    s = cat.get("summary")
    if s:
        return dict(s)
    ps = protocols()
    deep = sum(1 for p in ps if p.get("tier") == "deep")
    ident = sum(1 for p in ps if p.get("tier") == "identify")
    dev = len(device_profiles())
    return {"deep_dpi": deep, "identify": ident, "protocols_total": deep + ident,
            "device_profiles": dev, "recognized_total": deep + ident + dev}


def by_domain() -> dict:
    """Count recognized protocols per domain (industrial, utility, building, …)."""
    out: dict = {}
    for p in protocols():
        out[p.get("domain", "other")] = out.get(p.get("domain", "other"), 0) + 1
    return out


def vendors() -> list:
    """Distinct vendors across protocols + device profiles."""
    vs = {p.get("vendor") for p in protocols() if p.get("vendor")}
    vs |= {d.get("vendor") for d in device_profiles() if d.get("vendor")}
    return sorted(v for v in vs if v)
