# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Natural-language hunt — ask a question, get a structured, grounded hunt.

parse(q) turns plain language ("critical OT writes to exposed controllers from
an unknown host") into a deterministic filter over severity, engine, domain,
ATT&CK technique, protocol, kill-chain phase, asset/host and free text. run()
applies it to the current analysis (alerts, events, assets) and returns the
matches plus the parsed filter, so the analyst sees exactly what was searched.

Deterministic and offline — no model call required — so it behaves identically
in PoC, demo and air-gapped production. In production the same parsed filter can
be handed to an LLM planner; the grounding and the structured filter stay as the
guardrail. A library of prebuilt hunts and user-saved hunts is included.
"""
from __future__ import annotations

import re
from . import data

_SEV = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
_ENG = {"protocol": "Protocol", "physics": "Physics", "baseline": "Baseline",
        "boundary": "Boundary", "sequence": "Sequence", "iiot": "IIoT/IoT", "iot": "IIoT/IoT"}
_PROTO = ["modbus", "s7comm", "s7", "dnp3", "iec104", "iec-104", "goose", "opcua",
          "opc ua", "enipcip", "cip", "ethernet/ip", "bacnet", "tristation", "mqtt", "profinet"]
_KC = {"recon": "recon", "discovery": "develop", "lateral": "pivot", "pivot": "pivot",
       "impact": "impact", "execute": "execute", "execution": "execute", "persist": "install",
       "delivery": "delivery"}
_STOP = {"show", "me", "find", "all", "the", "a", "an", "of", "to", "from", "with", "on",
         "in", "and", "or", "that", "are", "is", "which", "what", "list", "any", "for",
         "hunt", "search", "detections", "alerts", "events", "assets", "where"}
# action verbs set `action_like`; don't also keep them as literal free-text (would over-filter)
_ACTION_WORDS = {"write", "writes", "writing", "download", "downloads", "command", "commands",
                 "setpoint", "setpoints", "program", "programs", "restart", "restarts",
                 "firmware", "exposed", "internet", "kev"}


def parse(q: str) -> dict:
    ql = (q or "").lower()
    toks = re.findall(r"[a-z0-9.\-/]+", ql)
    flt: dict = {"text": []}
    # severity
    for k, v in _SEV.items():
        if k in ql:
            flt["severity"] = v
    # engine
    for k, v in _ENG.items():
        if re.search(rf"\b{re.escape(k)}\b", ql):
            flt["engine"] = v
    # domain
    if re.search(r"\bcross.?domain\b|\bit[\s/]ot\b", ql):
        flt["domain"] = "x"
    elif re.search(r"\bot\b", ql):
        flt["domain"] = "ot"
    elif re.search(r"\bit\b", ql):
        flt["domain"] = "it"
    # technique
    techs = re.findall(r"\bt\d{3,4}(?:\.\d{3})?\b", ql)
    if techs:
        flt["technique"] = [t.upper() for t in techs]
    # protocol
    for p in _PROTO:
        if p in ql:
            flt["proto"] = {"s7": "s7comm", "iec-104": "iec104", "opc ua": "opcua",
                            "cip": "enipcip", "ethernet/ip": "enipcip"}.get(p, p)
            break
    # kill chain
    for k, v in _KC.items():
        if k in ql:
            flt["kill_chain"] = v
    # attributes
    if re.search(r"expos|internet|public.?facing", ql):
        flt["exposed"] = True
    if "kev" in ql:
        flt["kev"] = True
    if re.search(r"\bwrite|download|command|setpoint|program\b", ql):
        flt["action_like"] = True
    # explicit asset names / ips present in the question
    assets = [a["name"] for a in data.ASSETS if a["name"].lower() in ql] + \
             [a["ip"] for a in data.ASSETS if a["ip"] in ql]
    if assets:
        flt["host"] = assets
    # residual free-text terms
    known = set()
    for v in flt.values():
        if isinstance(v, list):
            known.update(str(x).lower() for x in v)
        elif isinstance(v, str):
            known.add(v.lower())
    flt["text"] = [t for t in toks if t not in _STOP and t not in known and len(t) > 2
                   and t not in _SEV and t not in _ENG and t not in _ACTION_WORDS][:6]
    return {k: v for k, v in flt.items() if v}


def _alert_match(a: dict, flt: dict) -> bool:
    rid = a.get("rule_id") or (a.get("rule") or {}).get("id", "")
    name = a.get("name") or (a.get("rule") or {}).get("name", "")
    eng = a.get("engine") or (a.get("rule") or {}).get("eng", "")
    sev = a.get("severity") or (a.get("rule") or {}).get("sev", "")
    dom = a.get("domain") or (a.get("rule") or {}).get("dom", "")
    techs = a.get("tech") or (a.get("rule") or {}).get("tech", [])
    detail = (a.get("detail") or "")
    hay = f"{rid} {name} {detail}".lower()
    if flt.get("severity") and sev != flt["severity"]:
        return False
    if flt.get("engine") and eng != flt["engine"]:
        return False
    if flt.get("domain") and dom != flt["domain"]:
        return False
    if flt.get("kill_chain") and (a.get("kill_chain") or (a.get("rule") or {}).get("kc")) != flt["kill_chain"]:
        return False
    if flt.get("technique") and not (set(flt["technique"]) & set(techs)):
        return False
    if flt.get("proto") and flt["proto"] not in hay:
        return False
    if flt.get("host") and not any(h.lower() in hay for h in flt["host"]):
        return False
    if flt.get("action_like") and not re.search(r"write|download|command|setpoint|program|restart|firmware", hay):
        return False
    for t in flt.get("text", []):
        if t not in hay:
            return False
    return True


def run(q: str, result: dict, limit: int = 100) -> dict:
    from .engine import slim_alert
    flt = parse(q)
    matched = [a for a in result.get("alerts", []) if _alert_match(a, flt)][:limit]
    # normalize to slim shape (handles both full and already-slim alerts)
    alerts = [slim_alert(a) if "rule" in a else a for a in matched]
    # events by proto/host/source/text
    events = []
    for e in result.get("events", []):
        hay = (e.get("raw", "") + " " + str(e.get("summary", ""))).lower()
        if flt.get("proto") and flt["proto"] not in hay:
            continue
        if flt.get("domain") and e.get("domain") != flt["domain"] and flt["domain"] != "x":
            continue
        if flt.get("host") and not any(h.lower() in hay for h in flt["host"]):
            continue
        if any(t not in hay for t in flt.get("text", [])):
            continue
        if flt.get("proto") or flt.get("host") or flt.get("text"):
            events.append({"ts": e["ts"], "source": e["source"], "summary": e["summary"]})
    # assets by exposure/kev/host
    assets = []
    for a in data.ASSETS:
        if flt.get("exposed") and not a.get("exposed"):
            continue
        if flt.get("kev") and not a.get("kev"):
            continue
        if flt.get("host") and a["name"] not in flt["host"] and a["ip"] not in flt["host"]:
            continue
        if flt.get("exposed") or flt.get("kev") or flt.get("host"):
            assets.append({"name": a["name"], "role": a["role"], "zone": a["zone"],
                           "exposed": a.get("exposed", False), "kev": a.get("kev", 0)})
    return {"query": q, "filter": flt, "counts": {"alerts": len(alerts),
            "events": len(events), "assets": len(assets)},
            "alerts": alerts, "events": events[:limit], "assets": assets}


# prebuilt hunt library (MITRE-/exposure-led)
LIBRARY = [
    {"id": "exposed-controller-writes", "name": "Writes to exposed controllers",
     "q": "critical ot write to exposed controller"},
    {"id": "non-scada-breaker", "name": "Breaker commands from non-SCADA sources",
     "q": "iec104 command impact"},
    {"id": "vendor-then-change", "name": "Vendor access followed by controller change",
     "q": "boundary vendor session then controller change"},
    {"id": "ransomware-to-ot", "name": "Ransomware chain reaching OT",
     "q": "critical ransomware impact"},
    {"id": "safety-system-tamper", "name": "Safety-system / SIS tampering",
     "q": "tristation safety program change"},
    {"id": "physics-implausible", "name": "Physically implausible process commands",
     "q": "physics setpoint rate interlock"},
    {"id": "exposed-assets", "name": "Internet-exposed assets with KEV",
     "q": "exposed kev assets"},
]

_SAVED: list = []


def library() -> list:
    return LIBRARY + _SAVED


def save(name: str, q: str) -> dict:
    item = {"id": re.sub(r"[^a-z0-9]+", "-", (name or q).lower()).strip("-")[:48],
            "name": name or q, "q": q, "saved": True}
    _SAVED[:] = [h for h in _SAVED if h["id"] != item["id"]] + [item]
    return item
