# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Protected safety-invariant enforcement — the core patent claim, backed by code.

No update (human, CLI or LLM) may make the engine autonomously write to a controller
or weaken a protected field.
"""
import pytest

from app import nerve_config


def test_enforcer_rejects_autonomous_controller_write():
    with pytest.raises(nerve_config.UpdateError):
        nerve_config._enforce_invariants(
            "playbooks", {"steps": [{"tier": 0, "action": "program download to PLC"}]})


def test_enforcer_allows_human_approved_controller_write():
    # tier above max_autonomous_tier (1) => requires human approval => allowed
    nerve_config._enforce_invariants(
        "playbooks", {"steps": [{"tier": 3, "action": "program download to PLC"}]})


def test_enforcer_blocks_protected_field_edit():
    with pytest.raises(nerve_config.UpdateError):
        nerve_config._enforce_invariants("safety", {"controller_write": "allowed"})


def test_enforcer_rejects_invalid_tier():
    with pytest.raises(nerve_config.UpdateError):
        nerve_config._enforce_invariants(
            "playbooks", {"steps": [{"tier": 9, "action": "notify soc"}]})


def test_update_rejects_unsafe_playbook_before_persist():
    # full update() path raises in the invariant check, before writing to config
    with pytest.raises(nerve_config.UpdateError):
        nerve_config.update("playbooks", {
            "id": "PB-UNSAFE", "name": "unsafe",
            "steps": [{"tier": 0, "action": "write setpoint to the controller"}]})
