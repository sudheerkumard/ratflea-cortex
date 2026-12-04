# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Enterprise edition.  Central Multi-Site Management (P0).

One management plane over every site and sensor in the estate: an
enterprise → region → site hierarchy, per-site and rolled-up risk scoring,
fleet (sensor) health, cross-site incident correlation, and HA / scale status.

The local single site (the Community deployment) appears as one site in the
fleet; the others model a real multi-plant estate. Enterprise-gated.
"""
from __future__ import annotations
from datetime import datetime, timezone

# region -> sites. The first site is "this" deployment (the Community node).
_FLEET = [
    {"region": "North America", "sites": [
        {"id": "riverside-wp", "name": "Riverside Water & Power", "sector": "Water & Power",
         "country": "US", "assets": 15, "sensors": 5, "online": 5, "risk": 78,
         "open_incidents": 1, "critical": 1, "compliance": 86, "this": True},
        {"id": "lakeside-gen", "name": "Lakeside Generation", "sector": "Power",
         "country": "US", "assets": 1240, "sensors": 12, "online": 12, "risk": 64,
         "open_incidents": 3, "critical": 0, "compliance": 91},
        {"id": "cardinal-pipe", "name": "Cardinal Pipeline — Sector 4", "sector": "Oil & Gas",
         "country": "US", "assets": 870, "sensors": 8, "online": 7, "risk": 72,
         "open_incidents": 2, "critical": 1, "compliance": 83}]},
    {"region": "EMEA", "sites": [
        {"id": "rotterdam-terminal", "name": "Rotterdam Terminal", "sector": "Oil & Gas",
         "country": "NL", "assets": 2100, "sensors": 18, "online": 18, "risk": 58,
         "open_incidents": 4, "critical": 0, "compliance": 94},
        {"id": "ruhr-steel", "name": "Ruhr Steelworks", "sector": "Manufacturing",
         "country": "DE", "assets": 3300, "sensors": 22, "online": 21, "risk": 69,
         "open_incidents": 6, "critical": 1, "compliance": 88}]},
    {"region": "APAC / India", "sites": [
        {"id": "mumbai-grid", "name": "Mumbai Grid Substations (6)", "sector": "Power",
         "country": "IN", "assets": 980, "sensors": 14, "online": 14, "risk": 61,
         "open_incidents": 2, "critical": 0, "compliance": 90},
        {"id": "chennai-mfg", "name": "Chennai Auto Plant", "sector": "Manufacturing",
         "country": "IN", "assets": 1560, "sensors": 11, "online": 10, "risk": 66,
         "open_incidents": 3, "critical": 0, "compliance": 85},
        {"id": "jamnagar-refinery", "name": "Jamnagar Refinery — Train 2", "sector": "Oil & Gas",
         "country": "IN", "assets": 4200, "sensors": 26, "online": 26, "risk": 70,
         "open_incidents": 5, "critical": 1, "compliance": 87}]},
]


def _all_sites():
    for r in _FLEET:
        for s in r["sites"]:
            yield r["region"], s


def rollup() -> dict:
    sites = [s for _, s in _all_sites()]
    n = len(sites)
    assets = sum(s["assets"] for s in sites)
    sensors = sum(s["sensors"] for s in sites)
    online = sum(s["online"] for s in sites)
    incidents = sum(s["open_incidents"] for s in sites)
    critical = sum(s["critical"] for s in sites)
    # asset-weighted enterprise risk and compliance
    risk = round(sum(s["risk"] * s["assets"] for s in sites) / assets) if assets else 0
    comp = round(sum(s["compliance"] * s["assets"] for s in sites) / assets) if assets else 0
    top = sorted(sites, key=lambda s: (s["critical"], s["risk"]), reverse=True)[:5]
    return {"sites": n, "regions": len(_FLEET), "assets": assets,
            "sensors": sensors, "sensors_online": online,
            "open_incidents": incidents, "critical": critical,
            "enterprise_risk": risk, "enterprise_compliance": comp,
            "highest_risk_sites": [{"id": s["id"], "name": s["name"],
                                    "risk": s["risk"], "critical": s["critical"]} for s in top]}


def fleet() -> dict:
    return {"generated": datetime.now(timezone.utc).isoformat(),
            "hierarchy": _FLEET, "rollup": rollup()}


def sites() -> dict:
    return {"sites": [{"region": r, **s} for r, s in _all_sites()]}


def cross_site_campaigns() -> list:
    """Incidents correlated across more than one site — the enterprise-only view."""
    return [
        {"id": "CAMP-2041", "name": "Credential-reuse across generation sites",
         "sites": ["lakeside-gen", "riverside-wp"], "actor": "VOLTZITE-like",
         "severity": "Critical", "technique": "T0859 / T1078",
         "detail": "Same stolen engineering credential seen pivoting at two plants within 24h."},
        {"id": "CAMP-2044", "name": "Modbus enumeration sweep — EMEA",
         "sites": ["rotterdam-terminal", "ruhr-steel"], "actor": "unattributed",
         "severity": "High", "technique": "T0842 / T0846",
         "detail": "Coordinated read-heavy scanning across two EMEA sites from one C2 range."},
    ]


def ha_status() -> dict:
    return {"mode": "active/active", "nodes": 3, "healthy": 3,
            "ingest_tps": 48000, "max_assets": 100000, "replication": "synchronous",
            "store": "PostgreSQL (clustered) + OpenSearch (3-node)",
            "note": "Horizontally scaled ingest and storage; site data residency honored per region."}


def summary() -> dict:
    return {"edition": "Enterprise", "feature": "fleet",
            "rollup": rollup(), "hierarchy": _FLEET,
            "campaigns": cross_site_campaigns(), "ha": ha_status()}
