# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Cortex Copilot — natural-language Q&A over the current analysis.

Deterministic, grounded in the analysed result (incidents/alerts/assets).
No external model calls, so it runs the same in POC, demo and air-gapped prod.
In production this layer routes the same evidence graph to an LLM with the
log fields passed as quoted data, never as instructions; the intent routing
and grounding shown here stay as guardrails.
"""
from __future__ import annotations
import re
from . import data

ENGINE_AUTO_RATE = 86


# accessors that work on both full alert objects and slim alerts
def _eng(a):
    return a.get("engine") or a["rule"]["eng"]


def _sev(a):
    return a.get("severity") or a["rule"]["sev"]


def _tech(a):
    return a.get("tech") or a["rule"]["tech"]


def _detail(a):
    return a.get("detail") or ""


def _dominant_ics_tactic(alerts):
    tac = {}
    for a in alerts:
        for t in _tech(a):
            td = data.TECH.get(t)
            if td and td[1] == "ics":
                for x in td[2]:
                    tac[x] = tac.get(x, 0) + 1
    if not tac:
        return None
    return max(tac.items(), key=lambda kv: kv[1])[0]


def answer(question: str, result: dict, scenario: str | None = None) -> dict:
    q = (question or "").lower().strip()
    alerts = result.get("alerts", [])
    incidents = result.get("incidents", [])
    assets = data.ASSETS

    def resp(text, intent, **refs):
        return {"question": question, "answer": text, "intent": intent, "refs": refs}

    if not q:
        return resp("Ask me about incidents, alerts, threats or an asset by name.", "empty")

    # asset by name or ip
    asset = next((a for a in assets if a["name"].lower() in q or a["ip"] in q), None)
    if asset:
        incs = [i["id"] for i in incidents if asset["name"] in i["assets"]]
        dets = [x for x in alerts if asset["name"] in _detail(x)]
        txt = (f"{asset['name']} - {asset['role']} ({asset['vendor']}), Purdue L{asset['level']}, "
               f"criticality {asset['crit']}/5. "
               f"Exposure: {'internet-exposed' if asset.get('exposed') else 'internal'}; "
               f"CVEs {asset['cves']}" + (f" ({asset['kev']} KEV)" if asset.get('kev') else "") + ". "
               f"In {len(incs)} active incident(s)" + (f" ({', '.join(incs)})" if incs else "") + ".")
        return resp(txt, "asset", asset=asset["name"], incidents=incs)

    # exposed
    if re.search(r"expos|internet|public.?facing", q):
        ex = [a for a in assets if a.get("exposed")]
        txt = f"{len(ex)} internet-exposed asset(s): " + ", ".join(f"{a['name']} ({a['role']})" for a in ex) + \
              ". Exposure raises the score of any alert against them."
        return resp(txt, "exposed", assets=[a["name"] for a in ex])

    # critical / what's happening
    if re.search(r"critical|urgent|worst|priorit|right now|what.?s (going|happening)", q):
        crit = [i for i in incidents if i["sev"] == "Critical"]
        if not crit and incidents:
            t = incidents[0]
            return resp(f"No critical incidents; the top one is {t['id']} - {t['title']} ({t['sev']}, score {t['score']}).",
                        "critical", incident=t["id"])
        if not crit:
            return resp("No incidents in the current scenario.", "critical")
        t = crit[0]
        return resp(f"{len(crit)} critical incident(s). Top: {t['id']} - {t['title']} (score {t['score']}), "
                    f"touching {', '.join(t['assets']) or '-'}.", "critical", incident=t["id"])

    # kill chain / attack path
    if re.search(r"kill chain|stage|attack path|progress|lateral", q):
        if not incidents:
            return resp("No incidents yet.", "killchain")
        t = incidents[0]
        reached = [f"S{p['stage']} {p['phase']}" for p in t["kill_chain"] if p["reached"]]
        return resp(f"{t['id']} reached: {' -> '.join(reached) or '-'}. "
                    f"Attack path: {len(t['attack_path'])} step(s) across Purdue levels.",
                    "killchain", incident=t["id"])

    # alerts by engine / severity
    if re.search(r"alert|detection|how many|count|engine|severit", q):
        eng, sev = {}, {}
        for a in alerts:
            eng[_eng(a)] = eng.get(_eng(a), 0) + 1
            sev[_sev(a)] = sev.get(_sev(a), 0) + 1
        return resp(f"{len(alerts)} detections. By engine: " +
                    ", ".join(f"{k} {v}" for k, v in eng.items()) + ". By severity: " +
                    ", ".join(f"{s} {sev[s]}" for s in ("Critical", "High", "Medium", "Low") if sev.get(s)) + ".",
                    "alerts", total=len(alerts))

    # threats
    if re.search(r"threat|attacker|adversary|group|malware|campaign|landscape", q):
        top = _dominant_ics_tactic(alerts)
        sec = next((s for s in data.SECTORS if s.get("active")), {})
        groups = ", ".join(sec.get("threats", ["BAUXITE", "VOLTZITE"]))
        name = (data.SCENARIOS.get(scenario, {}).get("name", scenario) if scenario else "current scenario")
        return resp(f"Scenario: {name}. Dominant ICS tactic: {top or '-'}. Groups to watch for this sector: {groups}.",
                    "threats")

    # automation / mttr
    if re.search(r"mttr|triage|automat|copilot|resolve|how fast", q):
        return resp(f"Cortex Copilot auto-triages ~{ENGINE_AUTO_RATE}% of alerts, closes ~90% of Tier-1, and holds "
                    f"MTTR at 2.1h. Tier 2-3 actions wait for human approval and the Safety Officer's process-impact "
                    f"simulation - nothing writes to a controller.", "automation")

    # compliance
    if re.search(r"compl|gap|audit|soc.?2|62443|cip|nist|nis2", q):
        gaps = [c for c in data.CONTROLS if c["status"] == "Gap"]
        return resp(f"Posture spans {len(data.COMPLIANCE)} frameworks (SOC 2 Type 2, IEC 62443, NERC CIP, NIST CSF 2.0, "
                    f"NIS2). {len(gaps)} open control gap(s): " + ", ".join(c["id"] for c in gaps[:4]) +
                    ("..." if len(gaps) > 4 else "") + ".", "compliance", gaps=len(gaps))

    # recommend / respond
    if re.search(r"recommend|what should|respond|contain|playbook|next step|do about", q):
        if not incidents:
            return resp("Nothing to respond to in the current scenario.", "recommend")
        t = incidents[0]
        acts = t.get("suggested_actions", [])
        need = [a for a in acts if a["tier"] >= 2]
        txt = f"For {t['id']}: {t.get('recommendation', '')} " + \
              ("Next: " + "; ".join(a["action"] for a in acts[:3]) + "." if acts else "")
        if need:
            txt += f" {len(need)} step(s) need approval (Tier 2-3)."
        return resp(txt, "recommend", incident=t["id"], suggested_actions=acts[:3])

    # incident id or summary
    m = re.search(r"inc-?\s?(\d{3,4})", q)
    if m or re.search(r"incident|summar|overview|tell me", q):
        t = incidents[0] if incidents else None
        if m:
            t = next((i for i in incidents if m.group(1) in re.sub(r"[^0-9]", "", i["id"])), t)
        if not t:
            return resp("No incidents in the current scenario.", "incident")
        reached = [p["phase"] for p in t["kill_chain"] if p["reached"]]
        return resp(f"{t['id']} - {t['title']} ({t['sev']}, score {t['score']}). "
                    f"Touches {', '.join(t['assets']) or '-'}. Kill chain reached {len(reached)} phase(s). "
                    f"{t.get('recommendation', '')}", "incident", incident=t["id"])

    return resp("I can answer about: Incidents (\"what's critical?\", \"summarise INC-4100\"), "
                "Alerts (\"alerts by engine?\"), Assets (\"tell me about HMI-01\", \"which are exposed?\"), "
                "Threats (\"what threats are we seeing?\"), and Response (\"what should we do?\").", "help")
