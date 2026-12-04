# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Production hardening — metrics, version, preflight, rate limiting."""
import importlib
import os

from fastapi.testclient import TestClient


def _client():
    from app.main import app
    return TestClient(app)


def test_metrics_exposition():
    c = _client()
    r = c.get("/metrics")
    assert r.status_code == 200
    body = r.text
    assert "nerve_up 1" in body
    assert "nerve_rules" in body and "nerve_http_requests_total" in body
    assert "# TYPE nerve_up gauge" in body


def test_version_endpoint_open():
    c = _client()
    r = c.get("/api/version")
    assert r.status_code == 200
    j = r.json()
    assert j["rules"] >= 60 and "version" in j


def test_preflight_warns_but_allows_in_demo():
    from app import ops, nerve_config, security, store
    res = ops.preflight(nerve_config, security, store.make_store())
    assert res["ok"] is True          # demo mode: no hard issues
    assert res["production"] is False


def test_preflight_flags_issues_in_production(monkeypatch):
    from app import ops, nerve_config, security, store
    monkeypatch.setenv("NERVE_ENV", "production")
    res = ops.preflight(nerve_config, security, store.make_store())
    # auth disabled in production is a hard issue (but not strict, so no raise)
    assert res["production"] is True
    assert any("auth" in i for i in res["issues"])


def test_rate_limiter_blocks(monkeypatch):
    monkeypatch.setenv("NERVE_RATE_LIMIT_PER_MIN", "5")
    # reload security so the limiter picks up the env (and reset its window)
    from app import security
    security._RL_HITS.clear()
    c = _client()
    codes = [c.get("/api/incidents").status_code for _ in range(8)]
    assert 429 in codes               # limiter kicks in after 5/min
    monkeypatch.delenv("NERVE_RATE_LIMIT_PER_MIN", raising=False)
    security._RL_HITS.clear()


def test_json_logging_configurable(monkeypatch):
    from app import ops
    monkeypatch.setenv("NERVE_LOG_JSON", "1")
    ops.configure_logging()           # should not raise
    import logging
    assert logging.getLogger().handlers
