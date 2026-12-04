# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Report builders (executive / compliance / incidents) in JSON, Markdown, CSV."""
from __future__ import annotations
from datetime import datetime, timezone
from . import data

PERIOD_LABEL = {"Weekly": "Week of 20-26 Oct 2026", "Monthly": "October 2026", "Yearly": "FY2026 (annualised)"}
MULT = {"Weekly": 1, "Monthly": 4, "Yearly": 50}


def _metrics(period, r):
    m = MULT.get(period, 1)
    inc, al, ev = r["incidents"], r["alerts"], r["events"]
    crit = sum(1 for i in inc if i["sev"] == "Critical")
    return {
        "incidents": len(inc) if period == "Weekly" else round(len(inc) * m * 0.65),
        "critical": crit if period == "Weekly" else round(crit * m * 0.5),
        "detections": round(len(al) * m), "events": round(len(ev) * m),
        "mttd": "34 min", "mttr": "2.1 h",
    }


def report_json(rtype, period, r):
    base = {"type": rtype, "period": period, "period_label": PERIOD_LABEL.get(period, period),
            "generated": datetime.now(timezone.utc).isoformat(), "site": "Riverside Water & Power (demo)",
            "classification": "Internal"}
    if rtype == "compliance":
        base["frameworks"] = data.COMPLIANCE
        base["open_findings"] = [c for c in data.CONTROLS if c["status"] != "Met"]
    elif rtype == "incidents":
        base["incidents"] = [{"id": i["id"], "severity": i["sev"], "score": i["score"],
                              "title": i["title"], "assets": i["assets"], "status": i["status"]} for i in r["incidents"]]
    else:
        base["metrics"] = _metrics(period, r)
        top = {}
        for a in r["alerts"]:
            top[a["rule"]["id"]] = top.get(a["rule"]["id"], 0) + 1
        base["top_detections"] = sorted([{"rule": k, "count": v} for k, v in top.items()], key=lambda x: -x["count"])[:5]
        if r["incidents"]:
            base["kill_chain_reached"] = [p["phase"] for p in r["incidents"][0]["kill_chain"] if p["reached"]]
    return base


def report_markdown(rtype, period, r):
    g = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    title = {"executive": "Executive Security Report", "compliance": "Compliance Attestation Report", "incidents": "Incident Log Report"}[rtype]
    o = [f"# RAT Flea Cortex - {title}", "", "Site: Riverside Water & Power (demo)",
         f"Period: {PERIOD_LABEL.get(period, period)}", f"Generated: {g} UTC", "Classification: Internal", ""]
    if rtype == "compliance":
        o += ["## Framework posture", "", "| Framework | Met | Total | % |", "|---|---|---|---|"]
        for c in data.COMPLIANCE:
            o.append(f"| {c['fw']} | {c['met']} | {c['total']} | {round(c['met']/c['total']*100)}% |")
        o += ["", "## Open findings", "", "| Control | Framework | Status | Requirement | Evidence |", "|---|---|---|---|---|"]
        for c in data.CONTROLS:
            if c["status"] != "Met":
                o.append(f"| {c['id']} | {c['fw']} | {c['status']} | {c['ctl']} | {c['evidence']} |")
    elif rtype == "incidents":
        o += ["## Incidents", "", "| ID | Severity | Score | Title | Assets |", "|---|---|---|---|---|"]
        for i in r["incidents"]:
            o.append(f"| {i['id']} | {i['sev']} | {i['score']} | {i['title']} | {'; '.join(i['assets']) or '-'} |")
    else:
        m = _metrics(period, r)
        o += ["## Key metrics", "", "| Metric | Value |", "|---|---|",
              f"| Incidents | {m['incidents']} ({m['critical']} critical) |", f"| Detections | {m['detections']} |",
              f"| Events analysed | {m['events']} |", f"| Mean time to detect | {m['mttd']} |",
              f"| Mean time to respond | {m['mttr']} |", "",
              "## Summary", "",
              "Cross-domain intrusion from a vendor remote session reached boiler and substation "
              "controllers; an OT-ASM-flagged internet exposure (HMI-01) was used. Reflex contained the "
              "boundary and recommended process-side actions."]
    return "\n".join(o) + "\n"


def report_csv(rtype, period, r):
    if rtype == "compliance":
        rows = ["framework,met,total,pct"]
        rows += [f"{c['fw']},{c['met']},{c['total']},{round(c['met']/c['total']*100)}" for c in data.COMPLIANCE]
        return "\n".join(rows) + "\n"
    if rtype == "incidents":
        rows = ["id,severity,score,title,assets,status"]
        rows += [f"{i['id']},{i['sev']},{i['score']},\"{i['title']}\",\"{'; '.join(i['assets'])}\",{i['status']}" for i in r["incidents"]]
        return "\n".join(rows) + "\n"
    m = _metrics(period, r)
    return "metric,value\n" + "\n".join(f"{k},{v}" for k, v in m.items()) + "\n"
