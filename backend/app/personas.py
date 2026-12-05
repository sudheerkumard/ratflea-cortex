# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Private AI Copilot personas.

Enterprise. Matches (and extends) Nozomi Vantage IQ's custom personas: the same
private, tenant-grounded copilot answers in the voice and priorities of the role
asking — a SOC analyst wants the next safe action, a CISO wants a board-ready risk
line, an OT engineer wants the process consequence. Each persona changes the lens,
the starter prompts and how an answer is framed; the grounding data is the same.
"""
from __future__ import annotations
from typing import Any

PERSONAS = [
    {"id": "soc_analyst", "name": "SOC Analyst", "glyph": "A", "focus": "Triage & investigation",
     "lens": "active incidents, correlated alerts, the next safe action",
     "tone": "concise, technical, action-first",
     "starters": ["Summarise the top incident and the safe next step",
                  "Which alerts are correlated right now?",
                  "What should I investigate first this shift?"]},
    {"id": "ot_engineer", "name": "OT Engineer", "glyph": "E", "focus": "Process & safety impact",
     "lens": "process consequence, controller/PLC state, maintenance windows",
     "tone": "plain language, process-first, safety-aware",
     "starters": ["Which assets put the process at risk right now?",
                  "Is any change happening outside the maintenance window?",
                  "What is the safety impact of the top incident?"]},
    {"id": "ciso", "name": "CISO", "glyph": "C", "focus": "Risk & board reporting",
     "lens": "enterprise risk, compliance posture, week-over-week trend",
     "tone": "board-ready, outcome-first, minimal jargon",
     "starters": ["Give me a board-ready risk summary",
                  "Are we audit-ready for NERC CIP and NIS2?",
                  "What is our single biggest exposure this week?"]},
    {"id": "responder", "name": "Incident Responder", "glyph": "R", "focus": "Containment",
     "lens": "containment steps, blast radius, evidence preservation",
     "tone": "decisive, step-by-step, OT-safe",
     "starters": ["Walk me through containing the top incident, OT-safely",
                  "What is the blast radius if this spreads?",
                  "What evidence must I preserve, and how?"]},
    {"id": "compliance", "name": "Compliance Officer", "glyph": "G", "focus": "Controls & evidence",
     "lens": "failing controls, evidence, framework mapping",
     "tone": "framework-anchored, evidence-first",
     "starters": ["Which controls are failing right now?",
                  "Show the evidence for IEC 62443 SR 5.1",
                  "What is blocking audit-readiness?"]},
]

_BY_ID = {p["id"]: p for p in PERSONAS}
DEFAULT = "soc_analyst"


def get(pid: str) -> dict:
    return _BY_ID.get(pid or "", _BY_ID[DEFAULT])


def catalog() -> dict:
    return {"personas": PERSONAS, "default": DEFAULT,
            "note": "The same tenant-grounded copilot, in your role's voice and priorities."}


def frame(pid: str, q: str, result: Any = None) -> dict:
    """Wrap a copilot answer with the persona lens (the enterprise copilot engine
    supplies the grounded body; this adds the role framing/priorities)."""
    p = get(pid)
    return {
        "persona": p["id"], "persona_name": p["name"], "focus": p["focus"],
        "lens": p["lens"], "tone": p["tone"], "question": q,
        "framing": f"Answering as a {p['name']} — prioritising {p['lens']}.",
    }
