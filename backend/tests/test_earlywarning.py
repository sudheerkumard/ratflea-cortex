# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Early Warning (OT pre-attack intel) — edition gating + engine behaviour."""
import os
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_locked_in_community(monkeypatch):
    monkeypatch.setenv("NERVE_EDITION", "Community")
    body = client.get("/api/earlywarning").json()
    assert body.get("edition_locked") is True
    assert body.get("feature") == "early_warning"
    assert body.get("value")                       # teaser carries the value bullets


def test_live_board_in_enterprise(monkeypatch):
    monkeypatch.setenv("NERVE_EDITION", "Enterprise")
    body = client.get("/api/earlywarning").json()
    assert body.get("generated") is True
    board = body["board"]
    assert board, "expected a non-empty early-warning board on the demo assets"
    # ranked descending by score
    scores = [x["score"] for x in board]
    assert scores == sorted(scores, reverse=True)
    # every item carries the differentiators: physics consequence + pre-emptive action
    top = board[0]
    for k in ("asset", "actor", "technique", "consequence", "action",
              "time_to_weaponization", "band", "detection"):
        assert top.get(k), f"missing {k}"
    assert top["band"] in ("Critical", "High", "Elevated", "Guarded")
    assert top["detection"] in ("Ready", "Gap")
    # headline stats are coherent
    h = body["headline"]
    assert h["assets_at_risk"] >= 1
    assert h["top_score"] == board[0]["score"]


def test_catalog_lists_early_warning():
    c = client.get("/api/editions").json()
    keys = {f["key"] for f in c["features"]}
    assert "early_warning" in keys
