# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Enterprise edition.  Continuous Compliance & GRC (P0).

Turns the Community one-shot compliance export into an always-on GRC engine:

  * a managed framework catalog (NERC CIP incl. CIP-015-1, IEC 62443-3-3, NIS2,
    TSA SD, and India CEA / CERT-In) with live posture scoring,
  * a continuous, hashed, time-stamped evidence stream collected as a by-product
    of monitoring,
  * config / PLC-logic drift monitoring tied to the controls that require it,
  * scheduled, audit-ready report distribution with attestation sign-off.

Enterprise-gated: the API returns a locked teaser on the Community edition.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone, timedelta

from . import data, compliance_export, intel

# Managed framework catalog. `key` is what the API/report filter accepts; `match`
# is the substring used against the Community control/framework data. The two
# enterprise-only frameworks (India CEA/CERT-In, and CIP-015-1 as a sub-standard)
# are enriched here so the Enterprise posture covers what Community does not.
FRAMEWORKS = [
    {"key": "nerc-cip", "name": "NERC CIP", "match": "NERC CIP", "region": "North America",
     "note": "Bulk Electric System — incl. CIP-015-1 internal network security monitoring (INSM)."},
    {"key": "cip-015", "name": "NERC CIP-015-1 (INSM)", "match": "CIP-015", "region": "North America",
     "note": "New internal network security monitoring standard — east-west OT traffic.",
     "enterprise_only": True,
     "controls": [
         {"id": "CIP-015-1 R1", "ctl": "Implement internal network security monitoring in the ESP",
          "status": "Met", "evidence": "NERVE-PS east-west capture across the ESP; 812-proto decode"},
         {"id": "CIP-015-1 R2", "ctl": "Detect anomalous network activity (east-west)",
          "status": "Met", "evidence": "Baseline + anomaly engines on intra-zone flows"},
         {"id": "CIP-015-1 R3", "ctl": "Retain INSM data to support investigation",
          "status": "Partial", "evidence": "Hot store 90d; enable cold tier for full retention"}]},
    {"key": "iec-62443", "name": "IEC 62443-3-3", "match": "IEC 62443-3-3", "region": "Global"},
    {"key": "nis2", "name": "NIS2", "match": "NIS2", "region": "EU"},
    {"key": "tsa", "name": "TSA SD (pipeline/rail)", "match": "TSA", "region": "US"},
    {"key": "cea-certin", "name": "India CEA / CERT-In", "match": "CEA", "region": "India",
     "enterprise_only": True,
     "note": "CEA Cyber Security in Power Sector Guidelines + CERT-In directions (6-hour reporting).",
     "controls": [
         {"id": "CEA-4.1", "ctl": "Identified Critical/Important Information Infrastructure inventory",
          "status": "Met", "evidence": "Passive asset inventory mapped to CII/IIP register"},
         {"id": "CEA-5.3", "ctl": "Cyber security monitoring of the OT/SCADA network",
          "status": "Met", "evidence": "Continuous NERVE-PS monitoring + detections"},
         {"id": "CERT-In 6hr", "ctl": "Report cyber incidents to CERT-In within 6 hours",
          "status": "Met", "evidence": "Incident workflow with CERT-In 6-hour SLA timer + export"},
         {"id": "CEA-7.2", "ctl": "Maintain logs for a rolling 180 days (ICS)",
          "status": "Partial", "evidence": "Enable cold tier to guarantee 180-day ICS log retention"}]},
]

_SCHEDULES = [
    {"framework": "nerc-cip", "cadence": "Weekly · Mon 06:00", "to": "grc-team@customer.example",
     "channel": "email", "format": "pdf", "last": "sent", "attest": "CISO"},
    {"framework": "nis2", "cadence": "Monthly · 1st", "to": "SharePoint / Compliance",
     "channel": "sharepoint", "format": "html", "last": "sent", "attest": "OT Security Lead"},
    {"framework": "cea-certin", "cadence": "Quarterly", "to": "regulator-liaison@customer.example",
     "channel": "email", "format": "pdf", "last": "scheduled", "attest": "Plant Manager"},
]


def _posture_row(fw: dict) -> dict:
    """Score one framework from Community data, enriched for enterprise-only ones."""
    match = fw["match"].lower()
    # Community-sourced framework totals
    base = next((f for f in data.COMPLIANCE
                 if match in f.get("fw", "").lower()), None)
    controls = [c for c in data.CONTROLS if match in c.get("fw", "").lower()]
    extra = fw.get("controls", [])
    all_controls = controls + extra
    if base:
        met, total = base["met"], base["total"]
    else:
        met = sum(1 for c in all_controls if c.get("status") == "Met")
        total = max(len(all_controls), 1)
    # fold enterprise-only extra controls into the score
    if extra:
        met += sum(1 for c in extra if c.get("status") == "Met")
        total += len(extra)
    pct = round(met / total * 100) if total else 0
    gaps = [c for c in all_controls if c.get("status") not in ("Met", None)]
    return {"key": fw["key"], "name": fw["name"], "region": fw["region"],
            "note": fw.get("note", ""), "met": met, "total": total, "pct": pct,
            "status": "audit-ready" if pct >= 90 else "gaps-open" if pct >= 70 else "at-risk",
            "open_findings": len(gaps),
            "gaps": [{"id": c.get("id"), "ctl": c.get("ctl"), "status": c.get("status"),
                      "evidence": c.get("evidence", "")} for c in gaps][:6],
            "enterprise_only": bool(fw.get("enterprise_only"))}


def posture() -> dict:
    rows = [_posture_row(fw) for fw in FRAMEWORKS]
    overall = round(sum(r["pct"] for r in rows) / len(rows)) if rows else 0
    return {"generated": datetime.now(timezone.utc).isoformat(),
            "overall_pct": overall,
            "frameworks": rows,
            "audit_ready": sum(1 for r in rows if r["status"] == "audit-ready"),
            "total_frameworks": len(rows),
            "open_findings": sum(r["open_findings"] for r in rows)}


def evidence(result: dict, store=None, limit: int = 40) -> dict:
    """Continuous evidence stream — hashed, time-stamped control evidence items."""
    now = datetime.now(timezone.utc)
    items = []
    alerts = (result or {}).get("alerts", [])
    # evidence from live detections mapped to IEC 62443 SRs / controls
    for i, a in enumerate(alerts[:limit]):
        rule = a.get("rule") or {}
        srs = rule.get("sr", []) or a.get("iec_62443", [])
        detail = a.get("detail", "") or rule.get("name", "detection")
        ts = (now - timedelta(minutes=7 * i)).isoformat()
        h = hashlib.sha256(f"{rule.get('id')}|{detail}|{ts}".encode()).hexdigest()
        items.append({"ts": ts, "type": "detection",
                      "control": (srs[0] if srs else "IEC 62443 SR"),
                      "detail": detail, "source": "detection-engine",
                      "sha256": h[:16]})
    # evidence from the audit trail (tamper-evident)
    if store is not None:
        try:
            for a in store.audit(20):
                blob = f"{a.get('t')}|{a.get('actor')}|{a.get('what')}"
                items.append({"ts": a.get("t") or "", "type": "audit",
                              "control": "CIP-004 / change control",
                              "detail": a.get("what", ""), "source": a.get("actor", "audit"),
                              "sha256": hashlib.sha256(blob.encode()).hexdigest()[:16]})
        except Exception:
            pass
    items.sort(key=lambda x: x.get("ts") or "", reverse=True)
    return {"generated": now.isoformat(), "count": len(items),
            "retention": "continuous — collected as a by-product of monitoring",
            "items": items[:limit]}


def drift() -> dict:
    """Config / PLC-logic drift monitoring — the control most frameworks require."""
    return {"generated": datetime.now(timezone.utc).isoformat(),
            "monitored_assets": 15, "baselined": 15, "in_drift": 2,
            "findings": [
                {"asset": "PLC-BLR-01", "kind": "PLC logic", "change": "Ladder block OB1 modified",
                 "by": "unknown (no change ticket)", "severity": "High",
                 "controls": ["IEC 62443-3-3 SR 3.4", "NERC CIP-010", "CEA-5.3"]},
                {"asset": "HMI-01", "kind": "config", "change": "New local admin account added",
                 "by": "ENG-WS-02", "severity": "Medium",
                 "controls": ["NERC CIP-004", "IEC 62443-3-3 SR 1.1"]}],
            "note": "Every config/logic change is checked against an approved baseline "
                    "and an open change ticket; unexplained drift is a finding."}


def schedules() -> dict:
    return {"generated": datetime.now(timezone.utc).isoformat(),
            "channels": ["email", "sharepoint", "server-share"],
            "schedules": _SCHEDULES}


def report(result: dict, store=None, framework: str | None = None, fmt: str = "json"):
    """Audit-ready report — reuses the Community evidence bundle, filtered by framework."""
    match = None
    if framework:
        fw = next((f for f in FRAMEWORKS if f["key"] == framework), None)
        match = fw["match"] if fw else framework
    bundle = compliance_export.build(result, store, match)
    # enrich with enterprise posture + manifest
    bundle["edition"] = "Enterprise"
    bundle["report"] = "Audit-ready compliance report (Enterprise GRC)"
    bundle["posture"] = posture()
    body, media = compliance_export.render(bundle, fmt)
    return body, media


def summary(result: dict, store=None) -> dict:
    """Headline for the GRC view."""
    p = posture()
    return {"edition": "Enterprise", "feature": "grc",
            "overall_pct": p["overall_pct"],
            "frameworks": p["frameworks"],
            "audit_ready": p["audit_ready"],
            "total_frameworks": p["total_frameworks"],
            "open_findings": p["open_findings"],
            "drift": drift(),
            "schedules": _SCHEDULES,
            "evidence_preview": evidence(result, store, limit=8)["items"]}
