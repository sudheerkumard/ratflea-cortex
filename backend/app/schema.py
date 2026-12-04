# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Schema validation for the config single-source-of-truth. Every change that
reaches the engine - from a person, `nervectl`, or an LLM via /api/engine/update
- is validated here first, so a malformed or unsafe edit can never load.
"""
from __future__ import annotations
from typing import List, Literal, Optional
from pydantic import BaseModel, Field, field_validator

SEVERITIES = ("Low", "Medium", "High", "Critical")
# Detection engines (methods). Protocol/Physics/Baseline/Boundary/Sequence/IIoT-IoT
# are the single/multi-event analytics; Intel matches IoCs/signatures; Identity
# covers OT identity & access misuse.
ENGINES = ("Protocol", "Physics", "Baseline", "Boundary", "Sequence",
           "IIoT/IoT", "Intel", "Identity")

# Log sources a declarative rule may bind to (see engine.parse()).
SOURCES = ("ICS", "HIST", "WIN", "EDR", "FW", "AUTH", "RA", "WIFI", "MQTT", "IOT", "any")
# Context flags a declarative rule may require (evaluated against asset/zone context).
CTX_FLAGS = ("src_unknown", "src_not_eng", "dst_isolated", "dst_exposed",
             "src_level_ge_4", "dst_level_le_2", "nonmaint", "cross_zone", "novel_control")
_OPS = ("eq", "neq", "in", "nin", "present", "absent", "contains", "regex",
        "gt", "lt", "gte", "lte")


class Predicate(BaseModel):
    """One field test on a parsed event's `f` dict, e.g. {f: func, in: [write, download]}."""
    f: str
    eq: Optional[str] = None
    neq: Optional[str] = None
    in_: Optional[List[str]] = Field(default=None, alias="in")
    nin: Optional[List[str]] = None
    present: Optional[bool] = None
    absent: Optional[bool] = None
    contains: Optional[str] = None
    regex: Optional[str] = None
    gt: Optional[float] = None
    lt: Optional[float] = None
    gte: Optional[float] = None
    lte: Optional[float] = None
    model_config = {"populate_by_name": True}


class When(BaseModel):
    """Declarative single-event match. The engine evaluates this generically, so a
    new detection is a config change — no code release."""
    src: str = "any"
    all: List[Predicate] = Field(default_factory=list)
    any: List[Predicate] = Field(default_factory=list)
    ctx: List[str] = Field(default_factory=list)

    @field_validator("src")
    @classmethod
    def _src_known(cls, v: str) -> str:
        if v not in SOURCES:
            raise ValueError(f"when.src must be one of {SOURCES}")
        return v

    @field_validator("ctx")
    @classmethod
    def _ctx_known(cls, v):
        bad = [c for c in v if c not in CTX_FLAGS]
        if bad:
            raise ValueError(f"unknown ctx flag(s) {bad}; allowed: {CTX_FLAGS}")
        return v


class Window(BaseModel):
    """Windowed threshold: fire when `count` events sharing `by` occur within `within` seconds."""
    by: List[str] = Field(default_factory=lambda: ["src"])
    count: int = Field(ge=2, default=5)
    within: float = Field(gt=0, default=60)


class Sequence(BaseModel):
    """Ordered multi-stage correlation sharing `by`, within `within` seconds."""
    stages: List[When] = Field(min_length=2)
    by: List[str] = Field(default_factory=lambda: ["src"])
    within: float = Field(gt=0, default=3600)


class Baseline(BaseModel):
    """First-seen / learned-good: fire on a `by` tuple absent from the baseline `set`."""
    by: List[str] = Field(default_factory=lambda: ["src", "proto", "fclass"])
    set: str = "flows"
    mode: Literal["first_seen", "rare"] = "first_seen"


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
    when: Optional[When] = None          # declarative, config-driven match (optional)
    win: Optional[Window] = None         # windowed threshold engine (optional)
    seq: Optional[Sequence] = None       # declarative sequence engine (optional)
    baseline: Optional[Baseline] = None  # first-seen baseline engine (optional)
    det: str = ""                        # detail template, e.g. "PROFINET {f.func} to {dst}"
    sector: str = ""                     # optional sector tag (power, water, oilgas, …)
    vendor: str = ""                     # optional vendor tag (siemens, rockwell, …)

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
