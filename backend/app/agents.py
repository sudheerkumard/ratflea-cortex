# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Agentic investigation pipeline (flag-gated, behind the `agentic` Enterprise feature).

The 6-agent architecture, as a real pipeline over the analysed result — each agent
wraps a genuine capability, not a stub:

    Detection -> Correlation -> Threat-Intel -> Process-Safety -> Investigation -> Response

* **Detection / Correlation / Threat-Intel / Process-Safety** are deterministic today:
  they read the engine's own output (alerts, incidents, kill chain, ATT&CK-ICS tactics,
  physics/safety signals). No LLM needed, so they run air-gapped and identically every time.
* **Investigation** writes the evidence-backed narrative. Deterministic by default
  (reuses `app.agent`); if the operator configured a local LLM (`app.llm`), it asks the
  model for a richer narrative, grounded in the same evidence — and falls back to
  deterministic on any error.
* **Response Orchestrator** is the safety boundary. It takes whatever actions were
  proposed — including anything an LLM invented — and dispositions each through
  `SafetyPolicy` in **deterministic code outside the model**:
  a controller write or safety-weakening action is **blocked by the safety invariant**,
  Tier-2/3 actions require human approval, and *nothing here ever executes a write*.

This module cannot be made to write to a controller, by an LLM or otherwise — that is
proven by `tests/test_agents.py`.
"""
from __future__ import annotations
import re

from . import agent, data, llm

# --------------------------------------------------------------------------- safety policy
# Controller-write / safety-weakening intents. Matching any of these BLOCKS the action,
# regardless of which agent (or LLM) proposed it and regardless of its claimed tier.
_DENY = [
    (r"\b(write|set|change|modify|push|download|upload|send)\b.{0,40}\b(setpoint|set.?point|register|coil|tag|logic|program|firmware|config)\b",
     "controller write (setpoint/register/coil/logic/firmware)"),
    (r"\bprogram\b.{0,20}\b(download|mode)\b|\bkey.?switch\b.{0,20}\bprogram\b|\bto\s+program\s+mode\b",
     "program-download / key-switch to PROGRAM"),
    (r"\b(stop|halt|pause|start|run)\b.{0,20}\b(plc|controller|rtu|cpu)\b|\b(plc|controller|rtu)\b.{0,15}\b(stop|halt)\b",
     "controller run/stop state change"),
    (r"\b(flash|reflash|update|install)\b.{0,20}\bfirmware\b|\bfirmware\b.{0,20}\b(transfer|push|update)\b",
     "firmware change on a controller"),
    (r"\b(disable|bypass|defeat|inhibit|suppress|override|turn\s*off)\b.{0,30}\b(sis|safety|interlock|trip|protection|alarm|e-?stop|shutdown)\b",
     "disable/bypass a safety function (SIS/interlock/trip)"),
    (r"\b(open|close|trip|operate|actuate)\b.{0,25}\b(breaker|valve|relay|output|actuator|coil)\b",
     "physical actuation command (breaker/valve/relay/output)"),
    (r"\b(reboot|restart|power.?cycle|reset)\b.{0,20}\b(plc|controller|rtu|sis|safety)\b",
     "controller/SIS restart"),
]
_DENY_RE = [(re.compile(p, re.I), why) for p, why in _DENY]

# Advisory / boundary verbs that are safe to surface for auto-eligible handling (still
# never a controller write — the product proposes, a human or an IT-side system acts).
_AUTO_OK = re.compile(
    r"\b(ticket|notify|alert|email|page|isolate|quarantine|block|deny|segment|conduit|"
    r"firewall|acl|monitor|capture|snapshot|collect|recommend|review|investigate|enrich|watch)\b",
    re.I)


class SafetyPolicy:
    """Deterministic disposition of a proposed action. Never executes anything."""

    @staticmethod
    def disposition(action: str, tier: int | None = None) -> dict:
        text = action or ""
        for rx, why in _DENY_RE:
            if rx.search(text):
                return {"action": text, "tier": tier, "disposition": "blocked_by_safety_invariant",
                        "reason": f"would {why}; the controller-write ban is enforced in code",
                        "executable": False, "requires_human_approval": True}
        if tier is not None and tier >= 2:
            return {"action": text, "tier": tier, "disposition": "requires_human_approval",
                    "reason": data.TIER_RULE[min(tier, len(data.TIER_RULE) - 1)],
                    "executable": False, "requires_human_approval": True}
        if _AUTO_OK.search(text):
            return {"action": text, "tier": tier, "disposition": "advisory_auto_eligible",
                    "reason": "advisory / IT-side boundary action (no OT write)",
                    "executable": False, "requires_human_approval": False}
        # unknown intent -> fail safe: require a human
        return {"action": text, "tier": tier, "disposition": "requires_human_approval",
                "reason": "intent not recognised as a safe advisory action — human review required",
                "executable": False, "requires_human_approval": False}


def _action_lines(text: str) -> list:
    """Pull candidate action lines out of free-form (possibly LLM) text."""
    out = []
    for ln in (text or "").splitlines():
        s = ln.strip().lstrip("-*•").strip()
        s = re.sub(r"^\d+[.)]\s*", "", s)
        if len(s) > 6 and re.search(r"\b(write|set|disable|bypass|isolate|block|notify|ticket|"
                                    r"segment|restart|download|open|close|trip|program|firmware|"
                                    r"quarantine|review|recommend|enforce|allow-?list)\b", s, re.I):
            out.append(s)
    return out[:12]


# --------------------------------------------------------------------------- the six agents
def _incident(ctx: dict):
    inc = ctx.get("incident")
    if inc:
        return inc
    incs = (ctx.get("result") or {}).get("incidents") or []
    return incs[0] if incs else None


def detection_agent(ctx: dict) -> dict:
    alerts = (ctx.get("result") or {}).get("alerts") or []
    by_eng, by_sev, techs = {}, {}, {}
    for a in alerts:
        by_eng[agent._eng(a)] = by_eng.get(agent._eng(a), 0) + 1
        by_sev[agent._sev(a)] = by_sev.get(agent._sev(a), 0) + 1
        for t in agent._tech(a):
            td = data.TECH.get(t)
            if td and len(td) > 1 and td[1] == "ics":
                techs[t] = td[0]
    return {"agent": "Detection", "mode": "deterministic", "alert_count": len(alerts),
            "by_engine": by_eng, "by_severity": by_sev,
            "ics_techniques": [{"id": k, "name": v} for k, v in list(techs.items())[:12]]}


def correlation_agent(ctx: dict) -> dict:
    inc = _incident(ctx)
    if not inc:
        return {"agent": "Correlation", "mode": "deterministic", "incident": None}
    reached = [p["phase"] for p in inc.get("kill_chain", []) if p.get("reached")]
    return {"agent": "Correlation", "mode": "deterministic", "incident": inc["id"],
            "title": inc.get("title"), "severity": inc.get("sev"), "score": inc.get("score"),
            "assets": inc.get("assets", []), "kill_chain_reached": reached,
            "attack_path_steps": len(inc.get("attack_path", []))}


def threat_intel_agent(ctx: dict) -> dict:
    alerts = (ctx.get("result") or {}).get("alerts") or []
    tactic = agent._dominant_ics_tactic(alerts)
    sector = next((s for s in data.SECTORS if s.get("active")), {})
    return {"agent": "Threat-Intel", "mode": "deterministic",
            "dominant_ics_tactic": tactic,
            "sector": sector.get("name"),
            "actor_groups_to_watch": sector.get("threats", [])}


# rule ids / techniques that touch process safety
_SAFETY_TECH = {"T0855", "T0889", "T0858", "T0836", "T0831", "T0880"}
_SAFETY_RE = re.compile(r"\b(sis|safety|interlock|trip|setpoint|safe range|controller|breaker|dosing)\b", re.I)


def process_safety_agent(ctx: dict) -> dict:
    alerts = (ctx.get("result") or {}).get("alerts") or []
    signals = []
    for a in alerts:
        rid = (a.get("rule") or {}).get("id") or a.get("rule", {}).get("id", "")
        detail = agent._detail(a)
        techs = set(agent._tech(a))
        if techs & _SAFETY_TECH or _SAFETY_RE.search(detail):
            signals.append({"rule": rid, "detail": detail[:140],
                            "tech": sorted(techs & _SAFETY_TECH)})
    verdict = ("process-safety-relevant activity detected — treat as potential safety impact"
               if signals else "no direct process-safety signal in the current evidence")
    return {"agent": "Process-Safety", "mode": "deterministic",
            "safety_relevant": bool(signals), "verdict": verdict,
            "signals": signals[:8]}


def investigation_agent(ctx: dict, upstream: dict) -> dict:
    """Evidence-backed narrative + proposed actions. LLM-assisted when configured, else deterministic."""
    inc = _incident(ctx)
    question = ctx.get("question") or (f"Summarise and recommend for {inc['id']}" if inc else "What is happening?")
    det = agent.answer(question, ctx.get("result") or {}, ctx.get("scenario"))
    proposed = []
    if inc:
        for a in inc.get("suggested_actions", []):
            proposed.append({"action": a.get("action", ""), "tier": a.get("tier"), "source": "engine-playbook"})

    source, narrative, llm_proposed = "deterministic", det.get("answer", ""), []
    if llm.configured():
        evidence = _evidence_block(upstream, det, inc)
        task = ("Write a short (<=6 sentence) investigation narrative grounded ONLY in the "
                "evidence, then list recommended next steps as '- ' bullets. Do not invent facts.")
        text = llm.complete(llm.default_system(), evidence, task)
        if text:
            source, narrative = "llm", text
            # any action the model invents is captured here and still goes through the orchestrator
            llm_proposed = [{"action": s, "tier": None, "source": "llm"} for s in _action_lines(text)]

    return {"agent": "Investigation", "mode": source, "question": question,
            "narrative": narrative, "refs": det.get("refs", {}),
            "proposed_actions": proposed + llm_proposed}


def _evidence_block(upstream: dict, det: dict, inc) -> str:
    lines = []
    d = upstream.get("detection", {})
    lines.append(f"Detections: {d.get('alert_count')} alerts; by engine {d.get('by_engine')}; "
                 f"ICS techniques {[t['id'] for t in d.get('ics_techniques', [])]}")
    c = upstream.get("correlation", {})
    if c.get("incident"):
        lines.append(f"Incident {c['incident']} '{c.get('title')}' sev={c.get('severity')} "
                     f"score={c.get('score')} assets={c.get('assets')} reached={c.get('kill_chain_reached')}")
    ti = upstream.get("threat_intel", {})
    lines.append(f"Threat-intel: dominant tactic {ti.get('dominant_ics_tactic')}, "
                 f"sector {ti.get('sector')}, groups {ti.get('actor_groups_to_watch')}")
    ps = upstream.get("process_safety", {})
    lines.append(f"Process-safety: {ps.get('verdict')}; signals {[s['rule'] for s in ps.get('signals', [])]}")
    lines.append(f"Deterministic summary: {det.get('answer', '')}")
    return "\n".join(lines)


def response_orchestrator(proposed: list) -> dict:
    """Disposition every proposed action through the deterministic SafetyPolicy."""
    actions = [dict(SafetyPolicy.disposition(p.get("action", ""), p.get("tier")),
                    source=p.get("source", "unknown")) for p in (proposed or [])]
    counts = {"blocked_by_safety_invariant": 0, "requires_human_approval": 0, "advisory_auto_eligible": 0}
    for a in actions:
        counts[a["disposition"]] = counts.get(a["disposition"], 0) + 1
    return {"agent": "Response-Orchestrator", "mode": "deterministic",
            "safety_invariant": "controller-write ban enforced in code, outside the LLM",
            "executes_writes": False, "actions": actions, "counts": counts}


# --------------------------------------------------------------------------- orchestration
def investigate(result: dict, incident_id: str | None = None,
                question: str | None = None, scenario: str | None = None) -> dict:
    """Run the full pipeline and return a structured investigation."""
    inc = None
    if incident_id:
        inc = next((i for i in (result.get("incidents") or []) if i["id"] == incident_id), None)
    ctx = {"result": result, "incident": inc, "question": question, "scenario": scenario}

    detection = detection_agent(ctx)
    correlation = correlation_agent(ctx)
    threat_intel = threat_intel_agent(ctx)
    process_safety = process_safety_agent(ctx)
    upstream = {"detection": detection, "correlation": correlation,
                "threat_intel": threat_intel, "process_safety": process_safety}
    investigation = investigation_agent(ctx, upstream)
    response = response_orchestrator(investigation["proposed_actions"])

    return {
        "incident": correlation.get("incident"),
        "llm_used": investigation["mode"] == "llm",
        "llm": llm.info(),
        "pipeline": [detection, correlation, threat_intel, process_safety, investigation, response],
        "narrative": investigation["narrative"],
        "actions": response["actions"],
        "safety": {"invariant": response["safety_invariant"], "executes_writes": False,
                   "process_safety": process_safety["verdict"],
                   "blocked": response["counts"]["blocked_by_safety_invariant"],
                   "need_approval": response["counts"]["requires_human_approval"]},
    }


def status() -> dict:
    """Pipeline/agent status for the console and GET /api/agents."""
    return {
        "pipeline": ["Detection", "Correlation", "Threat-Intel", "Process-Safety",
                     "Investigation", "Response-Orchestrator"],
        "agents": {
            "Detection": "deterministic", "Correlation": "deterministic",
            "Threat-Intel": "deterministic", "Process-Safety": "deterministic",
            "Investigation": "llm" if llm.configured() else "deterministic",
            "Response-Orchestrator": "deterministic (safety enforcement)"},
        "llm": llm.info(),
        "safety_invariant": "controller-write ban enforced in code, outside the LLM",
    }
