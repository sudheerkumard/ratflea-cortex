# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Compliance evidence export — turn detections, audit records and control status
into a mapped, hashed evidence bundle an auditor or regulator can consume.

For each control, RAT Flea Cortex links the live detections that evidence it (via the
IEC 62443 security-requirement tags the rules already carry), attaches the
tamper-evident audit excerpt and the coverage score, and emits a bundle with a
SHA-256 manifest so the export is self-verifying. Formats: json / csv / html /
markdown. Filter by framework for a single-standard attestation.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from . import data, intel


def _slim(a):
    rid = a.get("rule_id") or (a.get("rule") or {}).get("id")
    return {"rule_id": rid, "severity": a.get("severity") or (a.get("rule") or {}).get("sev"),
            "detail": a.get("detail", ""), "ts": a.get("ts") or (a.get("events", [{}])[-1].get("ts") if a.get("events") else "")}


def _controls_for(framework: str | None):
    if not framework:
        return data.CONTROLS
    fw = framework.lower()
    return [c for c in data.CONTROLS if fw in c.get("fw", "").lower()]


def _frameworks_for(framework: str | None):
    if not framework:
        return data.COMPLIANCE
    fw = framework.lower()
    return [f for f in data.COMPLIANCE if fw in f.get("fw", "").lower()]


def build(result: dict, store=None, framework: str | None = None) -> dict:
    alerts = result.get("alerts", []) if result else []
    slim = [_slim(a) for a in alerts]
    by_sr: dict = {}
    for a in alerts:
        for sr in (a.get("rule") or {}).get("sr", []) or (a.get("iec_62443") or []):
            by_sr.setdefault(sr, []).append((a.get("rule") or {}).get("id") or a.get("rule_id"))

    controls = []
    for c in _controls_for(framework):
        cid = c.get("id")
        supporting = sorted(set(by_sr.get(cid, [])))
        controls.append({**c, "supporting_detections": supporting,
                         "detection_count": len(supporting)})

    audit = []
    if store is not None:
        try:
            audit = store.audit(50)
        except Exception:
            audit = []

    core = {
        "frameworks": _frameworks_for(framework),
        "controls": controls,
        "open_findings": [c for c in controls if c.get("status") != "Met"],
        "coverage": intel.coverage(),
        "incidents": [{"id": i["id"], "sev": i["sev"], "title": i["title"],
                       "assets": i.get("assets", [])} for i in result.get("incidents", [])] if result else [],
        "detections_total": len(slim),
    }
    manifest_hash = hashlib.sha256(
        json.dumps(core, sort_keys=True, default=str).encode()).hexdigest()
    return {
        "product": "RAT Flea Cortex",
        "report": "Compliance evidence bundle",
        "framework": framework or "ALL",
        "generated": datetime.now(timezone.utc).isoformat(),
        "classification": "Confidential",
        "site": (getattr(data, "_ncfg", None) and None) or "customer environment",
        "evidence_manifest": {"sha256": manifest_hash, "audit_records": len(audit)},
        **core,
        "audit_excerpt": audit,
    }


# --------------------------------------------------------------------------- renderers
def to_csv(bundle: dict) -> str:
    rows = ["framework,control_id,control,status,evidence,detections,supporting"]
    for c in bundle["controls"]:
        rows.append(",".join([
            _q(c.get("fw", "")), _q(c.get("id", "")), _q(c.get("ctl", "")),
            _q(c.get("status", "")), _q(c.get("evidence", "")),
            str(c.get("detection_count", 0)), _q("; ".join(c.get("supporting_detections", [])))]))
    return "\n".join(rows) + "\n"


def _q(s: str) -> str:
    s = str(s)
    return '"' + s.replace('"', '""') + '"' if ("," in s or '"' in s) else s


def to_markdown(bundle: dict) -> str:
    o = [f"# RAT Flea Cortex — Compliance Evidence Bundle",
         "", f"Framework: **{bundle['framework']}**  ·  Generated: {bundle['generated']}",
         f"Classification: {bundle['classification']}  ·  "
         f"Manifest SHA-256: `{bundle['evidence_manifest']['sha256'][:16]}…`", "",
         "## Framework posture", "", "| Framework | Met | Total | % |", "|---|---|---|---|"]
    for f in bundle["frameworks"]:
        o.append(f"| {f['fw']} | {f['met']} | {f['total']} | {round(f['met']/f['total']*100)}% |")
    o += ["", "## Controls & evidence", "",
          "| Framework | Control | Status | Evidence | Detections |", "|---|---|---|---|---|"]
    for c in bundle["controls"]:
        det = ", ".join(c.get("supporting_detections", [])) or "—"
        o.append(f"| {c.get('fw','')} | {c.get('id','')} — {c.get('ctl','')} | {c.get('status','')} "
                 f"| {c.get('evidence','')} | {det} |")
    cov = bundle["coverage"]["attack_ics"]
    o += ["", "## Coverage", "",
          f"- ATT&CK for ICS technique coverage: **{cov['pct']}%** ({cov['covered']}/{cov['total']})",
          f"- Open findings: **{len(bundle['open_findings'])}**",
          f"- Detections in evidence: **{bundle['detections_total']}**", ""]
    return "\n".join(o) + "\n"


def to_html(bundle: dict) -> str:
    cov = bundle["coverage"]["attack_ics"]
    rows = "".join(
        f"<tr><td>{c.get('fw','')}</td><td>{c.get('id','')}</td><td>{c.get('ctl','')}</td>"
        f"<td class='s-{c.get('status','').lower()}'>{c.get('status','')}</td>"
        f"<td>{c.get('evidence','')}</td><td>{', '.join(c.get('supporting_detections',[])) or '—'}</td></tr>"
        for c in bundle["controls"])
    fw_rows = "".join(
        f"<tr><td>{f['fw']}</td><td>{f['met']}/{f['total']}</td><td>{round(f['met']/f['total']*100)}%</td></tr>"
        for f in bundle["frameworks"])
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>RAT Flea Cortex — Compliance Evidence</title><style>
body{{font-family:Arial,Helvetica,sans-serif;color:#1b2430;max-width:1000px;margin:24px auto;padding:0 16px}}
h1{{color:#0e5f9e}} table{{border-collapse:collapse;width:100%;margin:12px 0;font-size:13px}}
th,td{{border:1px solid #d6e2ef;padding:6px 8px;text-align:left}} th{{background:#e6f2fc;color:#0e5f9e}}
.s-gap{{color:#c23b33;font-weight:700}} .s-met{{color:#12805c;font-weight:700}} .s-partial{{color:#b8860b;font-weight:700}}
.meta{{color:#5a6880;font-size:12px}} .kpi{{display:inline-block;background:#eef5fc;border:1px solid #d6e2ef;border-radius:8px;padding:8px 14px;margin:4px 8px 4px 0}}
</style></head><body>
<h1>RAT Flea Cortex — Compliance Evidence Bundle</h1>
<p class="meta">Framework: <b>{bundle['framework']}</b> · Generated: {bundle['generated']} · Classification: {bundle['classification']}<br>
Manifest SHA-256: <code>{bundle['evidence_manifest']['sha256']}</code></p>
<div><span class="kpi">ATT&CK ICS coverage: <b>{cov['pct']}%</b></span>
<span class="kpi">Open findings: <b>{len(bundle['open_findings'])}</b></span>
<span class="kpi">Detections: <b>{bundle['detections_total']}</b></span></div>
<h2>Framework posture</h2><table><tr><th>Framework</th><th>Met</th><th>%</th></tr>{fw_rows}</table>
<h2>Controls &amp; evidence</h2>
<table><tr><th>Framework</th><th>Control</th><th>Requirement</th><th>Status</th><th>Evidence</th><th>Detections</th></tr>{rows}</table>
<p class="meta">RAT Flea Cortex · Apache-2.0 · evidence linked to live detections and the tamper-evident audit trail.</p>
</body></html>"""


def render(bundle: dict, fmt: str):
    fmt = (fmt or "json").lower()
    if fmt == "csv":
        return to_csv(bundle), "text/csv"
    if fmt in ("md", "markdown"):
        return to_markdown(bundle), "text/markdown"
    if fmt == "html":
        return to_html(bundle), "text/html"
    return bundle, "application/json"
