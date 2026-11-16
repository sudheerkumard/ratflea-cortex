"""NERVE Cortex(TM) - PROPRIETARY. Proprietary and unpublished work of Sudheer Kumar; patent application in preparation.

Schema validation for the config single-source-of-truth. Every change that
reaches the engine - from a person, `nervectl`, or an LLM via /api/engine/update
- is validated here first, so a malformed or unsafe edit can never load.
"""
from __future__ import annotations
from typing import List, Literal
from pydantic import BaseModel, Field, field_validator

SEVERITIES = ("Low", "Medium", "High", "Critical")
ENGINES = ("Protocol", "Physics", "Baseline", "Boundary", "Sequence", "IIoT/IoT")


class Rule(BaseModel):
    id: str = Field(pattern=r"^CTX-[A-Z0-9]+-\d+$")
    eng: str
    dom: Literal["it", "ot", "iiot", "x"]
    sev: Literal["Low", "Medium", "High", "Critical"]
    name: str = Field(min_length=3, max_length=160)
    tech: List[str] = Field(default_factory=list)
    sr: List[str] = Field(default_factory=list)
    pb: str = ""
    kc: str = ""

    @field_validator("eng")
    @classmethod
    def _eng_known(cls, v: str) -> str:
        if v not in ENGINES:
            raise ValueError(f"eng must be one of {ENGINES}")
        return v


class Plugin(BaseModel):
    category: str
    name: str = Field(min_length=2)
    direction: Literal["in", "out", "bi"]
    method: str
    status: Literal["Connected", "Available"] = "Available"


class PlaybookStep(BaseModel):
    tier: int = Field(ge=0, le=3)
    action: str = Field(min_length=3)


class Playbook(BaseModel):
    id: str = Field(pattern=r"^RX-[A-Z0-9]+$")
    name: str
    steps: List[PlaybookStep]


class Scenario(BaseModel):
    key: str = Field(pattern=r"^[a-z0-9-]+$")
    name: str
    logs: str = Field(min_length=10)


_MODELS = {"rules": Rule, "connectors": Plugin, "playbooks": Playbook, "scenarios": Scenario}


def validate_item(target: str, item: dict) -> dict:
    """Validate one item for a target collection; returns the normalized dict."""
    if target not in _MODELS:
        raise ValueError(f"unknown target '{target}'; allowed: {sorted(_MODELS)}")
    model = _MODELS[target].model_validate(item)
    return model.model_dump()
