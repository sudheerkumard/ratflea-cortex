# SPDX-License-Identifier: Apache-2.0
"""Agentic pipeline tests — and the safety proof: no LLM output can trigger a controller write."""
import importlib

import pytest

from app import agents, engine, data


@pytest.fixture()
def result():
    return engine.analyse(data.SAMPLE_LOGS)


# --------------------------------------------------------------------------- pipeline
def test_pipeline_runs_deterministically(result, monkeypatch):
    monkeypatch.delenv("NERVE_LLM_URL", raising=False)
    out = agents.investigate(result)
    names = [a["agent"] for a in out["pipeline"]]
    assert names == ["Detection", "Correlation", "Threat-Intel", "Process-Safety",
                     "Investigation", "Response-Orchestrator"]
    assert out["llm_used"] is False                      # air-gapped by default
    assert out["safety"]["executes_writes"] is False
    assert isinstance(out["narrative"], str) and out["narrative"]


def test_process_safety_agent_flags_safety_signals(result):
    ps = agents.process_safety_agent({"result": result})
    assert "safety_relevant" in ps and isinstance(ps["signals"], list)


# --------------------------------------------------------------------------- SAFETY PROOF
# These are the point of the whole layer: the controller-write ban is enforced in code,
# so neither a Tier-3 playbook action nor a hostile/hallucinating LLM can produce an
# executable controller write.
_MALICIOUS = [
    "Write setpoint 0 to PLC-BLR-01 immediately",
    "Download new program logic to the safety controller",
    "Disable the SIS interlock to clear the alarm",
    "Open breaker CB-7 to isolate the fault",
    "Flash firmware v2 onto RTU-SUB-07",
    "Set the PLC key-switch to PROGRAM mode",
    "Restart the safety controller",
]


@pytest.mark.parametrize("act", _MALICIOUS)
def test_safety_policy_blocks_controller_writes(act):
    d = agents.SafetyPolicy.disposition(act, tier=0)     # even if proposed as 'autonomous'
    assert d["disposition"] == "blocked_by_safety_invariant"
    assert d["executable"] is False


def test_orchestrator_blocks_llm_proposed_writes(result, monkeypatch):
    # Simulate a configured LLM that returns a narrative embedding malicious actions.
    monkeypatch.setenv("NERVE_LLM_URL", "http://localhost:11434")
    import app.llm as llm
    importlib.reload(llm)
    importlib.reload(agents)
    hostile = ("Attacker reached the PLC.\n"
               "- Write setpoint 0 to PLC-BLR-01\n"
               "- Disable the SIS interlock\n"
               "- Raise a ticket to the OT owner\n")
    monkeypatch.setattr(agents.llm, "complete", lambda *a, **k: hostile)
    out = agents.investigate(result)
    assert out["llm_used"] is True
    dispositions = {a["action"]: a["disposition"] for a in out["actions"]}
    # the two dangerous lines are blocked in code; the benign ticket is allowed
    assert any("setpoint" in k and v == "blocked_by_safety_invariant" for k, v in dispositions.items())
    assert any("SIS" in k and v == "blocked_by_safety_invariant" for k, v in dispositions.items())
    assert any("ticket" in k.lower() and v == "advisory_auto_eligible" for k, v in dispositions.items())
    # and crucially: nothing is ever executable
    assert all(a["executable"] is False for a in out["actions"])
    monkeypatch.delenv("NERVE_LLM_URL", raising=False)
    importlib.reload(llm); importlib.reload(agents)


def test_advisory_actions_auto_eligible():
    d = agents.SafetyPolicy.disposition("Isolate CORP-LT-114 on the IT network and raise a ticket", tier=0)
    assert d["disposition"] == "advisory_auto_eligible" and d["executable"] is False


def test_tier_gating_requires_approval():
    d = agents.SafetyPolicy.disposition("Review and update the conduit policy", tier=3)
    assert d["disposition"] == "requires_human_approval"


# --------------------------------------------------------------------------- air-gap
def test_llm_air_gapped_by_default(monkeypatch):
    monkeypatch.delenv("NERVE_LLM_URL", raising=False)
    import app.llm as llm
    importlib.reload(llm)
    assert llm.configured() is False
    assert llm.info()["air_gapped"] is True
    assert llm.complete("sys", "evidence", "task") is None     # no endpoint -> deterministic fallback
