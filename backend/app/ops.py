# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Operational hardening — the production-readiness layer:
  * metrics      : a dependency-free Prometheus text exposition (/metrics)
  * logging      : optional structured JSON logs (NERVE_LOG_JSON=1)
  * preflight    : fail-fast configuration checks for production deployments

Everything here is safe to run in demo/PoC (no-ops or warnings) and tightens
automatically when NERVE_ENV=production (or NERVE_STRICT=1).
"""
from __future__ import annotations

import json
import logging
import os
import time

log = logging.getLogger("nerve.ops")

# ---- lightweight request metrics (incremented by the security middleware) ---
METRICS = {"requests_total": 0, "by_status": {}, "started": time.time()}


def record_request(status: int) -> None:
    METRICS["requests_total"] += 1
    k = f"{status // 100}xx"
    METRICS["by_status"][k] = METRICS["by_status"].get(k, 0) + 1


def _m(name, value, labels="", help_="", typ="gauge", emitted=set()):
    lines = []
    if name not in emitted:
        lines.append(f"# HELP {name} {help_}")
        lines.append(f"# TYPE {name} {typ}")
        emitted.add(name)
    lines.append(f"{name}{labels} {value}")
    return "\n".join(lines)


def prometheus(snapshot: dict) -> str:
    """Render current platform state as Prometheus exposition text."""
    emitted: set = set()
    out = []
    g = lambda n, v, h: out.append(_m(n, v, "", h, "gauge", emitted))
    c = lambda n, v, h: out.append(_m(n, v, "", h, "counter", emitted))
    g("nerve_up", 1, "1 if the platform is serving")
    g("nerve_uptime_seconds", round(time.time() - METRICS["started"]), "process uptime")
    g("nerve_rules", snapshot.get("rules", 0), "detection rules loaded")
    g("nerve_events", snapshot.get("events", 0), "events in current analysis")
    g("nerve_alerts", snapshot.get("alerts", 0), "alerts in current analysis")
    g("nerve_incidents", snapshot.get("incidents", 0), "incidents in current analysis")
    g("nerve_critical_incidents", snapshot.get("critical", 0), "critical incidents")
    g("nerve_coverage_attack_ics_pct", snapshot.get("coverage_pct", 0), "ATT&CK-ICS coverage %")
    g("nerve_auth_enabled", 1 if snapshot.get("auth_enabled") else 0, "auth enabled")
    g("nerve_store_ready", 1 if snapshot.get("store_ready") else 0, "datastore reachable")
    c("nerve_ingest_received_total", snapshot.get("ingest_received", 0), "lines ingested")
    c("nerve_ingest_alerts_total", snapshot.get("ingest_alerts", 0), "alerts from ingestion")
    c("nerve_intel_refresh_cycles_total", snapshot.get("intel_cycles", 0), "intel refresh cycles")
    c("nerve_http_requests_total", METRICS["requests_total"], "HTTP requests served")
    for k, v in sorted(METRICS["by_status"].items()):
        out.append(_m("nerve_http_responses_total", v, f'{{class="{k}"}}',
                      "HTTP responses by class", "counter", emitted))
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- logging
class _JsonFormatter(logging.Formatter):
    def format(self, rec: logging.LogRecord) -> str:
        payload = {"ts": self.formatTime(rec, "%Y-%m-%dT%H:%M:%S%z"),
                   "level": rec.levelname, "logger": rec.name, "msg": rec.getMessage()}
        if rec.exc_info:
            payload["exc"] = self.formatException(rec.exc_info)
        return json.dumps(payload)


def configure_logging() -> None:
    level = os.environ.get("NERVE_LOG_LEVEL", "INFO").upper()
    root = logging.getLogger()
    root.setLevel(getattr(logging, level, logging.INFO))
    handler = logging.StreamHandler()
    if os.environ.get("NERVE_LOG_JSON", "").lower() in ("1", "true", "yes", "on"):
        handler.setFormatter(_JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.handlers[:] = [handler]


# --------------------------------------------------------------------------- preflight
def is_production() -> bool:
    return (os.environ.get("NERVE_ENV", "").lower() in ("prod", "production")
            or os.environ.get("NERVE_STRICT", "").lower() in ("1", "true", "yes", "on"))


def preflight(nerve_config, security, store_obj) -> dict:
    """Production configuration checks. In production, hard failures raise."""
    issues: list = []
    warnings: list = []
    prod = is_production()

    if prod and not security.auth_enabled():
        issues.append("auth is disabled (set security.auth.enabled or NERVE_AUTH_ENABLED=true)")
    if prod and not security.cors_origins():
        warnings.append("CORS allow_origins is empty (no browser origin may call the API)")
    if prod and "*" in (security.cors_origins() or []):
        issues.append("CORS allow_origins is '*' — not permitted in production")
    info = store_obj.info() if store_obj else {}
    if prod and info.get("backend") == "memory":
        warnings.append("storage backend is 'memory' — set storage.backend: sql (durable) for production")
    if not info.get("ready", True):
        warnings.append("datastore is not reachable (platform will fall back to memory)")
    if len(getattr(nerve_config, "RULES", [])) == 0:
        issues.append("no detection rules loaded (config missing or invalid)")

    result = {"production": prod, "ok": not issues, "issues": issues, "warnings": warnings}
    for w in warnings:
        log.warning("preflight: %s", w)
    for i in issues:
        log.error("preflight: %s", i)
    if prod and issues and os.environ.get("NERVE_STRICT", "").lower() in ("1", "true", "yes", "on"):
        raise RuntimeError("RAT Flea Cortex preflight failed: " + "; ".join(issues))
    return result
