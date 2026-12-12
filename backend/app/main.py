# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex POC API.

FastAPI service that runs the detection engine over OT/IT/IIoT telemetry and
exposes incidents, assets, detections, compliance posture and reports.
Also serves the demo console as static files.

Run:  uvicorn app.main:app --reload --port 8000
Docs: http://localhost:8000/api/docs
"""
from __future__ import annotations
import asyncio
import os
import secrets
import threading
from collections import deque
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Depends, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from typing import Any
from . import (data, engine, reports, agent, nerve_config, security, store, ingest,
               adapters, intel, hunt, onboarding, compliance_export, ops, segmentation, catalog, auth,
               editions, earlywarning, personas, rba, attackpaths, segrec, inventory, siem,
               agents)

# Optional Enterprise add-on — the private `ratflea-cortex-enterprise` package.
# It is NOT part of this open-source (Community) build. When it is not installed,
# every Enterprise endpoint returns a locked teaser; when a licensed customer drops
# the add-on in (and sets NERVE_EDITION=Enterprise), the real handlers take over.
try:
    from . import grc, fleet, copilot, entp1          # type: ignore
    ENTERPRISE_INSTALLED = True
except ImportError:
    grc = fleet = copilot = entp1 = None              # type: ignore
    ENTERPRISE_INSTALLED = False


def _ent(key):
    """Return a locked teaser when the Enterprise add-on is absent or not licensed,
    else None (meaning the real Enterprise handler should run)."""
    if not ENTERPRISE_INSTALLED:
        return editions.locked_payload(key)
    return editions.gate(key)

ops.configure_logging()

app = FastAPI(
    title=f"{nerve_config.PRODUCT.get('name', 'RAT Flea Cortex')} API",
    version=str(nerve_config.PRODUCT.get("version", "1.0.0")),
    description="Open-source OT + IIoT + IoT SIEM & SOAR — config-driven RAT Flea Cortex engine.",
    docs_url="/api/docs", openapi_url="/api/openapi.json",
)
app.add_middleware(CORSMiddleware, allow_origins=security.cors_origins(),
                   allow_methods=["*"], allow_headers=["*"])
security.install(app)   # API-key/RBAC auth (off by default), security headers, request IDs

# Seed the built-in demo scenario, or boot a FRESH (empty) console for a real
# customer. Controlled by NERVE_SEED_DEMO (env) or ingestion.seed_demo (config);
# default true so the out-of-box experience still shows the walkthrough data.
def _seed_demo() -> bool:
    # Explicit override (env, then config) always wins.
    env = os.environ.get("NERVE_SEED_DEMO")
    if env is not None:
        return env.strip().lower() in ("1", "true", "yes", "on")
    cfg = (nerve_config.INGESTION or {}).get("seed_demo")
    if cfg is not None:
        return bool(cfg)
    # Not set: the built-in demo/showcase dataset is an Enterprise capability
    # (a sales/demo tool). It loads by default only on the Enterprise edition;
    # the free Community edition starts FRESH (a real product, no sample data).
    return editions.is_enterprise()


SEED_DEMO = _seed_demo()


def _assets():
    """Asset inventory for the API — the curated demo inventory when seeding the
    walkthrough, otherwise discovered live from telemetry (inventory.current)."""
    return inventory.current(STATE.get("result"))


# analysis state (demo scenario when seeding; empty telemetry on a fresh install)
STATE = {"raw": data.SAMPLE_LOGS if SEED_DEMO else "",
         "scenario": (nerve_config.ENGINE_default() or "water-intrusion") if SEED_DEMO else "fresh"}
STORE = store.make_store()   # memory (default) | sql/Postgres | opensearch


def _snapshot(result: dict) -> dict:
    """Serializable snapshot of the current analysis for the persistence tier."""
    return {
        "incidents": result["incidents"],
        "alerts": [engine.slim_alert(a) for a in result["alerts"]],
        "events": [{"ts": e["ts"], "source": e["source"], "domain": e["domain"],
                    "host": e["host"], "summary": e["summary"]} for e in result["events"]],
    }


def _run():
    STATE["result"] = engine.analyse(STATE["raw"])
    try:
        STORE.save_analysis(STATE.get("scenario"), _snapshot(STATE["result"]))
    except Exception:  # persistence is best-effort; never breaks analysis
        pass
    return STATE["result"]


_run()


def _seed_siem():
    """Seed the retained SIEM index so Search/Hunt has history out of the box, and
    two tenants so the MSSP multi-site scope is demonstrable."""
    if not SEED_DEMO:
        return
    try:
        r = STATE["result"]
        siem.record(r["events"], r["alerts"], tenant="Riverside W&P", site="Riverside W&P", source="nerve-ps")
        siem.record(r["events"][:24], r["alerts"][:12], tenant="Lakeside Generation",
                    site="Lakeside Generation", source="nerve-ps")
    except Exception:
        pass


_seed_siem()


class IngestBody(BaseModel):
    logs: str
    replace: bool = True


class PushBody(BaseModel):
    lines: str                       # one or more raw log lines (newline-separated)


# ----------------------------------------------------------------- live streaming
_WINDOW = int((nerve_config.INGESTION or {}).get("window", 400))
LIVE_RAW: deque = deque(maxlen=_WINDOW)
_live_seen: set = set()
_live_lock = threading.Lock()


def _ingest_line(line: str, source: str = "push") -> int:
    """Process one streamed log line through the real engine; persist + broadcast."""
    line = line.strip()
    if not line:
        return 0
    with _live_lock:
        LIVE_RAW.append(line)
        result = engine.analyse("\n".join(LIVE_RAW))
        STATE["raw"] = "\n".join(LIVE_RAW)
        STATE["result"] = result
        STATE["scenario"] = "live"
    ingest.HUB.stats["received"] += 1
    # publish the parsed event(s) from this line
    evs, _bad = engine.parse(line)
    for e in evs:
        ingest.HUB.publish({"type": "event", "ts": e["ts"], "source": e["source"],
                            "domain": e["domain"], "host": e.get("host"), "summary": e["summary"],
                            "feed": source})
    # publish any newly-seen alert (signature = rule + time + detail)
    new_alerts = 0
    for a in result["alerts"]:
        sig = f'{a["rule"]["id"]}|{a["t"]}|{a["detail"]}'
        if sig not in _live_seen:
            _live_seen.add(sig)
            sl = engine.slim_alert(a)
            ingest.HUB.publish({"type": "alert", "severity": sl["severity"], "rule_id": sl["rule_id"],
                                "name": sl["name"], "engine": sl["engine"],
                                "host": a["events"][-1].get("host"), "detail": sl["detail"],
                                "ts": sl["ts"], "feed": source})
            ingest.HUB.stats["alerts"] += 1
            new_alerts += 1
    if len(_live_seen) > 4000:               # bound memory
        _live_seen.clear()
    try:
        STORE.save_analysis("live", _snapshot(result))
    except Exception:
        pass
    return new_alerts


class AskBody(BaseModel):
    question: str


# ----------------------------------------------------------------- meta
@app.get("/api/health")
def health():
    r = STATE["result"]
    return {"status": "ok", "version": app.version, "time": datetime.now(timezone.utc).isoformat(),
            "events": len(r["events"]), "alerts": len(r["alerts"]), "incidents": len(r["incidents"])}


@app.get("/api/ready")
def ready():
    """Readiness probe: engine loaded, config parsed, analysis produced, store reachable."""
    ok = bool(STATE.get("result")) and len(data.RULES) > 0
    return {"ready": ok, "rules": len(data.RULES), "scenario": STATE.get("scenario"),
            "auth_enabled": security.auth_enabled(), "store": STORE.info()}


@app.get("/api/version")
def version():
    """Build/version info for ops and support."""
    return {"product": nerve_config.PRODUCT.get("name", "RAT Flea Cortex"),
            "version": app.version, "edition": nerve_config.PRODUCT.get("edition"),
            "production": ops.is_production(),
            "rules": len(data.RULES), "engines": nerve_config.ENGINE.get("detection_engines", []),
            "protocols": catalog.summary(),
            "store": STORE.info().get("backend"), "auth_enabled": security.auth_enabled()}


@app.get("/api/protocols")
def protocols(tier: str = "", domain: str = "", q: str = "", limit: int = 1000):
    """Protocol recognition catalog — the two-tier model (deep DPI + identification) plus
    device profiles. `tier` filters deep|identify; `domain` and `q` filter the list."""
    items = catalog.protocols()
    if tier:
        items = [p for p in items if p.get("tier") == tier]
    if domain:
        items = [p for p in items if p.get("domain") == domain]
    if q:
        ql = q.lower()
        items = [p for p in items if ql in (p.get("name", "") + " " + p.get("vendor", "")).lower()]
    return {"summary": catalog.summary(), "by_domain": catalog.by_domain(),
            "vendors": len(catalog.vendors()), "count": len(items), "protocols": items[:limit]}


@app.get("/api/protocols/summary")
def protocols_summary():
    """Honest headline counts: deep-DPI vs recognized (protocols + variants + device profiles)."""
    return {"summary": catalog.summary(), "by_domain": catalog.by_domain(),
            "vendors": len(catalog.vendors()),
            "note": "Deep-DPI = full function-code decode. Recognized = protocols + variants + "
                    "device profiles identified by port/ethertype/signature (counted as peers do)."}


@app.get("/metrics")
def metrics():
    """Prometheus metrics exposition (dependency-free)."""
    r = STATE["result"]
    cov = intel.coverage().get("attack_ics", {})
    snap = {
        "rules": len(data.RULES), "events": len(r["events"]), "alerts": len(r["alerts"]),
        "incidents": len(r["incidents"]),
        "critical": sum(1 for i in r["incidents"] if i["sev"] == "Critical"),
        "coverage_pct": cov.get("pct", 0),
        "auth_enabled": security.auth_enabled(), "store_ready": STORE.info().get("ready", False),
        "ingest_received": ingest.HUB.stats.get("received", 0),
        "ingest_alerts": ingest.HUB.stats.get("alerts", 0),
        "intel_cycles": intel.STATS.get("cycles", 0),
    }
    return PlainTextResponse(ops.prometheus(snap), media_type="text/plain; version=0.0.4")


# ----------------------------------------------------------------- persistence tier
@app.get("/api/store/health")
def store_health():
    """Persistence backend status + row counts (proves the data tier is live)."""
    return {"store": STORE.info(), "counts": STORE.counts()}


@app.get("/api/store/incidents")
def store_incidents(limit: int = 50):
    return STORE.recent_incidents(limit)


@app.get("/api/store/alerts")
def store_alerts(limit: int = 200):
    return STORE.recent_alerts(limit)


@app.get("/api/store/events")
def store_events(q: str = "", limit: int = 200):
    return STORE.search_events(q, limit)


@app.get("/api/store/audit")
def store_audit(limit: int = 100):
    return STORE.audit(limit)


@app.get("/api/store/archive")
def store_archive(limit: int = 500):
    """Cold-tier (object-store) archive manifest — runs retained beyond the hot window.
    Empty on non-tiered backends."""
    if not hasattr(STORE, "archive_list"):
        return {"tiered": False, "archived": []}
    runs = STORE.archive_list(limit)
    return {"tiered": True, "count": len(runs), "archived": runs}


class RestoreBody(BaseModel):
    run_id: str


@app.post("/api/store/archive/restore", dependencies=[Depends(security.require_role("admin"))])
def store_archive_restore(body: RestoreBody):
    """Restore an archived run from the cold tier back into the hot tier for querying."""
    if not hasattr(STORE, "restore_run"):
        raise HTTPException(400, "archive/restore requires the tiered storage backend")
    manifest = STORE.restore_run(body.run_id)
    if not manifest:
        raise HTTPException(404, f"run {body.run_id} not found in cold archive")
    STORE.append_audit("api", "store.archive.restore", body.run_id)
    return {"restored": body.run_id, "manifest": manifest}


# ----------------------------------------------------------------- live streaming API
@app.on_event("startup")
async def _start_streaming():
    ingest.HUB.attach_loop(asyncio.get_running_loop())
    # threat-intel feed automation (air-gapped-safe: records refreshes; a
    # per-deployment loader can pull STIX/TAXII, CISA KEV, MISP at runtime)
    try:
        if nerve_config.FEATURE_FLAGS.get("threat_intel", True):
            interval = float(os.environ.get("NERVE_INTEL_REFRESH_SEC", "3600"))
            intel.start(interval)
    except Exception:
        pass
    # scheduled segmentation config collection (air-gapped-safe; samples if no sources)
    try:
        seg_int = float(os.environ.get("NERVE_SEG_COLLECT_SEC",
                        (data.SEGMENTATION.get("collection", {}) or {}).get("interval_sec", 3600)))
        segmentation.start_collection(seg_int)
        _publish_segmentation_timeline()      # push current violations onto the live timeline
    except Exception:
        pass
    cfg = dict(nerve_config.INGESTION or {})
    # make scenario telemetry available to the synthetic generator
    cfg["_demo_lines"] = [ln for s in data.SCENARIOS.values()
                          for ln in (s.get("logs", "") or "").splitlines() if ln.strip()]
    mode = ingest.start(cfg, _ingest_line)
    if mode != "off":
        STATE["scenario"] = "live"
    # production-readiness preflight (warns in demo; raises only under NERVE_STRICT)
    try:
        ops.preflight(nerve_config, security, STORE)
    except RuntimeError:
        raise


@app.on_event("shutdown")
def _stop_streaming():
    ingest.stop_all()


@app.get("/api/stream")
async def stream():
    """Server-Sent Events: live events + alerts as the engine processes the feed."""
    return StreamingResponse(ingest.HUB.sse(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no",
                                      "Connection": "keep-alive"})


@app.post("/api/stream/push", dependencies=[Depends(security.require_role("responder"))])
def stream_push(body: PushBody):
    """HTTP push ingestion (HEC-style): post raw log lines; they stream through the engine."""
    n = alerts = 0
    for line in body.lines.splitlines():
        if line.strip():
            alerts += _ingest_line(line.strip(), "push")
            n += 1
    return {"ingested": n, "new_alerts": alerts, "stats": ingest.HUB.stats}


@app.get("/api/stream/status")
def stream_status():
    return {"stats": ingest.HUB.stats, "window": len(LIVE_RAW),
            "live": STATE.get("scenario") == "live"}


class AdapterBody(BaseModel):
    vendor: str                      # nozomi | claroty | dragos | cef | generic
    payload: Any                     # dict, list of dicts, or raw string (CEF/syslog)


@app.get("/api/ingest/adapters")
def ingest_adapters():
    """Third-party sensor adapters available for normalization/ingest."""
    return {"supported": adapters.SUPPORTED,
            "note": "POST a vendor payload to /api/ingest/adapter to normalize and stream it."}


@app.post("/api/ingest/adapter", dependencies=[Depends(security.require_role("responder"))])
def ingest_adapter(body: AdapterBody):
    """Normalize a third-party sensor alert (Nozomi/Claroty/Dragos/CEF/generic) and
    stream it through the RAT Flea Cortex engine — sensor-agnostic ingestion."""
    try:
        lines = adapters.normalize(body.vendor, body.payload)
    except ValueError as e:
        raise HTTPException(400, str(e))
    new_alerts = sum(_ingest_line(ln, body.vendor.lower()) for ln in lines)
    STORE.append_audit("api", f"ingest.adapter:{body.vendor.lower()}", f"{len(lines)} line(s)")
    return {"vendor": body.vendor.lower(), "normalized": len(lines),
            "lines": lines, "new_alerts": new_alerts, "stats": ingest.HUB.stats}


class TelemetryBody(BaseModel):
    lines: str                       # RAT Flea Cortex normalized telemetry (newline-separated), from app.wire
    sensor: str = "nerve-ps"         # reporting sensor id (feed label on the live stream)
    tenant: str = "default"          # MSSP: which customer/tenant this feed belongs to
    site: str = ""                   # optional site within the tenant


@app.post("/api/ingest/telemetry", dependencies=[Depends(security.require_role("responder"))])
def ingest_telemetry(body: TelemetryBody, request: Request):
    """Collector endpoint for the native NERVE-PS passive sensor. It decodes OT traffic
    to RAT Flea Cortex normalized telemetry (app.wire) and forwards it here; each line streams
    through the engine and onto the live console — closing the sensor→engine→console loop.
    Everything is retained, tenant-tagged, in the searchable SIEM index."""
    tgt = (body.tenant or "default")
    if not security.tenant_authorized(getattr(request.state, "principal", None), tgt):
        STORE.append_audit("api", "ingest.telemetry.denied", f"tenant={tgt}")
        raise HTTPException(403, "not authorized to write to the requested tenant")
    feed = f"sensor:{(body.sensor or 'nerve-ps').strip().lower()}"
    n = alerts = 0
    for line in body.lines.splitlines():
        if line.strip():
            alerts += _ingest_line(line.strip(), feed)
            n += 1
    # retain this batch in the searchable, multi-tenant SIEM index
    try:
        batch = engine.analyse(body.lines)
        siem.record(batch["events"], batch["alerts"], tenant=(body.tenant or "default"),
                    site=body.site, source=(body.sensor or "nerve-ps"))
    except Exception:
        pass
    STORE.append_audit("api", f"ingest.telemetry:{feed}", f"{n} line(s)")
    return {"sensor": (body.sensor or "nerve-ps"), "ingested": n, "new_alerts": alerts,
            "tenant": (body.tenant or "default"), "indexed": True, "stats": ingest.HUB.stats}


@app.get("/api/overview")
def overview():
    r = STATE["result"]
    eng_counts = {}
    for a in r["alerts"]:
        eng_counts[a["rule"]["eng"]] = eng_counts.get(a["rule"]["eng"], 0) + 1
    met = sum(c["met"] for c in data.COMPLIANCE)
    tot = sum(c["total"] for c in data.COMPLIANCE)
    return {
        "events": len(r["events"]), "ot_events": sum(1 for e in r["events"] if e["domain"] == "ot"),
        "alerts": len(r["alerts"]), "rules_fired": len({a["rule"]["id"] for a in r["alerts"]}), "rules_total": len(data.RULES),
        "incidents": len(r["incidents"]), "critical_incidents": sum(1 for i in r["incidents"] if i["sev"] == "Critical"),
        "assets": len(_assets()), "exposed_assets": sum(1 for a in _assets() if a.get("exposed")),
        "kev_assets": sum(1 for a in _assets() if a.get("kev")),
        "iiot_iot_assets": sum(1 for a in _assets() if a.get("cls")),
        "detections_by_engine": eng_counts, "compliance_pct": round(met / tot * 100),
    }


# ----------------------------------------------------------------- core resources
@app.get("/api/incidents")
def incidents():
    return STATE["result"]["incidents"]


@app.get("/api/incidents/{incident_id}")
def incident(incident_id: str):
    inc = next((i for i in STATE["result"]["incidents"] if i["id"] == incident_id), None)
    if not inc:
        raise HTTPException(404, "incident not found")
    return inc


@app.get("/api/alerts")
def alerts():
    return [engine.slim_alert(a) for a in STATE["result"]["alerts"]]


@app.get("/api/events")
def events(limit: int = 200):
    out = []
    for e in STATE["result"]["events"][:limit]:
        out.append({"id": e["id"], "ts": e["ts"], "source": e["source"], "domain": e["domain"],
                    "host": e["host"], "summary": e["summary"], "raw": e["raw"]})
    return out


@app.get("/api/assets")
def assets():
    return _assets()


@app.get("/api/assets/{name}")
def asset(name: str):
    a = engine.asset_of(name)
    if not a:
        raise HTTPException(404, "asset not found")
    r = STATE["result"]
    inc = [i["id"] for i in r["incidents"] if name in i["assets"]]
    dets = [engine.slim_alert(x) for x in r["alerts"]
            if any((e["dstAsset"] or {}).get("name") == name or (e["srcAsset"] or {}).get("name") == name for e in x["events"])]
    return {"asset": a, "incidents": inc, "detections": dets}


@app.get("/api/rules")
def rules():
    return data.RULES


@app.get("/api/sectors")
def sectors():
    return data.SECTORS


def _tenant_grant(request: Request) -> list:
    """The caller's granted tenant list, derived from the authenticated principal."""
    return security.allowed_tenants(getattr(request.state, "principal", None))


@app.get("/api/search")
def search(request: Request, q: str = "", tenant: str = "", limit: int = 200):
    """Real SIEM search over the RETAINED, multi-tenant event history.
    Supports field predicates (proto=modbus, host=PLC-BLR-01, severity=critical,
    src=10.0.0.9, kind=alert, k!=v, k~substr, score>20), free text, a time window
    (last=24h / 7d / 1h) and tenant/site scoping.

    Tenant isolation is enforced server-side: the result is confined to the tenants
    the caller is granted, and an explicit cross-tenant query is refused (403)."""
    allowed = _tenant_grant(request)
    res = siem.search(q, tenant=tenant or None, limit=limit, allowed=allowed)
    if res.get("denied"):
        STORE.append_audit("api", "siem.search.denied",
                           f"tenant={res.get('tenant')} q={q!r} grant={allowed}")
        raise HTTPException(403, "not authorized for the requested tenant")
    STORE.append_audit("api", "siem.search",
                       f"tenant={res.get('tenant')} q={q!r} hits={res.get('total')}")
    # quick asset nav alongside the event hits
    ql = q.lower().replace("last=", "").split()
    res["assets"] = [a for a in _assets()
                     if any(t in (a.get("name", "") + a.get("ip", "") + a.get("role", "") +
                                  a.get("zone", "")).lower() for t in ql)] if ql else []
    return res


@app.get("/api/siem/tenants")
def siem_tenants(request: Request):
    return {"tenants": siem.tenants(allowed=_tenant_grant(request))}


@app.get("/api/siem/sources")
def siem_sources(request: Request):
    return {"sources": siem.sources(allowed=_tenant_grant(request))}


@app.get("/api/siem/stats")
def siem_stats(request: Request):
    return siem.stats(allowed=_tenant_grant(request))


@app.delete("/api/siem/tenant/{tenant}", dependencies=[Depends(security.require_role("admin"))])
def siem_purge_tenant(tenant: str, request: Request):
    """Delete one tenant's retained data (retention policy / right-to-erasure).
    Admin role required, and the caller must be granted that tenant."""
    if not security.tenant_authorized(getattr(request.state, "principal", None), tenant):
        STORE.append_audit("api", "siem.purge.denied", f"tenant={tenant}")
        raise HTTPException(403, "not authorized for the requested tenant")
    removed = siem.purge(tenant)
    STORE.append_audit("api", "siem.purge", f"tenant={tenant} removed={removed}")
    return {"tenant": tenant, "removed": removed}


# ----------------------------------------------------------------- compliance
@app.get("/api/compliance")
def compliance():
    return {"frameworks": data.COMPLIANCE, "controls": data.CONTROLS,
            "gaps": [c for c in data.CONTROLS if c["status"] != "Met"]}


@app.get("/api/compliance/export")
def compliance_export_endpoint(framework: str = "", fmt: str = "json"):
    """Export a mapped, hashed compliance evidence bundle (json|csv|html|md)."""
    bundle = compliance_export.build(STATE["result"], STORE, framework or None)
    body, media = compliance_export.render(bundle, fmt)
    STORE.append_audit("api", "compliance.export", f"{framework or 'ALL'}:{fmt}")
    if media == "application/json":
        return body
    return PlainTextResponse(body if isinstance(body, str) else str(body), media_type=media)


# ----------------------------------------------------------- editions (open-core)
@app.get("/api/editions")
def editions_catalog():
    """Edition + full feature catalog. Community lists Enterprise features as locked
    so the console can show what the upgrade unlocks."""
    return editions.catalog()


# ------------------------------------------------- Enterprise P0: Compliance & GRC
@app.get("/api/grc")
def grc_summary():
    g = _ent("grc")
    if g:
        return g
    return grc.summary(STATE["result"], STORE)


@app.get("/api/grc/posture")
def grc_posture():
    g = _ent("grc")
    return g if g else grc.posture()


@app.get("/api/grc/evidence")
def grc_evidence(limit: int = 40):
    g = _ent("grc")
    return g if g else grc.evidence(STATE["result"], STORE, limit)


@app.get("/api/grc/drift")
def grc_drift():
    g = _ent("grc")
    return g if g else grc.drift()


@app.get("/api/grc/report")
def grc_report(framework: str = "", fmt: str = "json"):
    g = _ent("grc")
    if g:
        return g
    body, media = grc.report(STATE["result"], STORE, framework or None, fmt)
    STORE.append_audit("api", "grc.report", f"{framework or 'ALL'}:{fmt}")
    if media == "application/json":
        return body
    return PlainTextResponse(body if isinstance(body, str) else str(body), media_type=media)


# --------------------------------------------- Enterprise P0: Multi-site fleet
@app.get("/api/fleet")
def fleet_summary():
    g = _ent("fleet")
    return g if g else fleet.summary()


@app.get("/api/fleet/rollup")
def fleet_rollup():
    g = _ent("fleet")
    return g if g else fleet.rollup()


# ----------------------------------------------- Enterprise P0: Private AI copilot
@app.get("/api/copilot")
def copilot_summary():
    g = _ent("copilot")
    return g if g else copilot.summary(STATE["result"])


class CopilotAsk(BaseModel):
    q: str = ""


@app.post("/api/copilot/ask", dependencies=[Depends(security.require_role("analyst"))])
def copilot_ask(body: CopilotAsk):
    g = _ent("copilot")
    return g if g else copilot.ask(body.q, STATE["result"], STATE.get("scenario"))


# ------------------------------------------------------- Enterprise P1 features
@app.get("/api/enterprise/{feature}")
def enterprise_p1(feature: str):
    if feature not in ("ti", "siemxdr", "pra", "exposure"):
        raise HTTPException(404, "unknown enterprise feature")
    g = _ent(feature)
    return g if g else entp1.summary(feature)


# ------------------------------------- Enterprise P0: Early Warning (OT pre-attack intel)
# Gated on edition (not the private add-on) so the engine ships in the open-core build
# and is demoable under NERVE_EDITION=Enterprise; Community sees the locked teaser.
@app.get("/api/earlywarning")
def early_warning_board():
    g = editions.gate("early_warning")
    return g if g else earlywarning.summary(STATE["result"])


# ----------------------------- Enterprise: Copilot personas (match Vantage IQ personas)
@app.get("/api/copilot/personas")
def copilot_personas():
    g = editions.gate("copilot")
    return g if g else personas.catalog()


# --------------------- Enterprise P1: Agentic investigation pipeline (6 agents + local LLM)
# Gated on edition so the pipeline ships in the open-core build and is demoable under
# NERVE_EDITION=Enterprise; Community sees the locked teaser. The LLM is off unless the
# operator sets NERVE_LLM_URL (air-gapped by default). Safety enforcement is in code.
@app.get("/api/agents")
def agents_status():
    g = editions.gate("agentic")
    return g if g else agents.status()


class AgentInvestigate(BaseModel):
    incident_id: str = ""
    question: str = ""


@app.post("/api/agents/investigate", dependencies=[Depends(security.require_role("analyst"))])
def agents_investigate(body: AgentInvestigate):
    g = editions.gate("agentic")
    if g:
        return g
    out = agents.investigate(STATE["result"], incident_id=body.incident_id or None,
                             question=body.question or None, scenario=STATE.get("scenario"))
    STORE.append_audit("api", "agents.investigate",
                       f"incident={out.get('incident')} llm={out.get('llm_used')} "
                       f"blocked={out['safety']['blocked']} approval={out['safety']['need_approval']}")
    return out


# ---------------------------- Enterprise P1: Risk-Based Alerting + dedup (Splunk RBA / VIPR)
@app.get("/api/rba")
def rba_notables():
    g = editions.gate("rba")
    return g if g else rba.summary(STATE["result"])


# ------------------------- Enterprise: live IT→OT attack paths (reuses exposure entitlement)
@app.get("/api/attackpaths")
def attack_paths():
    g = editions.gate("exposure")
    return g if g else attackpaths.summary(STATE["result"])


# --------------------------- Enterprise P1: AI segmentation policy recommendations
@app.get("/api/segmentation/recommend")
def segmentation_recommend():
    g = editions.gate("seg_ai")
    return g if g else segrec.recommendations(STATE["result"])


# ----------------------------------------- Live asset inventory (discovered from telemetry)
@app.get("/api/inventory")
def inventory_summary():
    return inventory.summary(STATE.get("result"))


# ----------------------------------------------------------------- onboarding
class RegisterSensorBody(BaseModel):
    name: str
    type: str = "nerve-ps"
    zone: str = ""
    feed: str = "passive"
    tags: list = []


@app.get("/api/onboarding/plan")
def onboarding_plan():
    return {"plan": onboarding.plan(), "sensors": onboarding.sensors()}


@app.get("/api/onboarding/status")
def onboarding_status():
    return onboarding.run(STORE, STATE["result"], _ingest_line)


@app.get("/api/onboarding/report")
def onboarding_report():
    return onboarding.run(STORE, STATE["result"], _ingest_line)


@app.post("/api/onboarding/register", dependencies=[Depends(security.require_role("responder"))])
def onboarding_register(body: RegisterSensorBody):
    item = onboarding.register(body.name, body.type, body.zone, body.feed, body.tags)
    STORE.append_audit("api", "onboarding.register", body.name)
    return item


class BaselineLearnBody(BaseModel):
    logs: str = ""                   # telemetry window; empty -> use the current analysis window
    apply: bool = False              # true writes learned baselines + calibrated thresholds


@app.post("/api/onboarding/baseline/learn", dependencies=[Depends(security.require_role("admin"))])
def onboarding_baseline_learn(body: BaselineLearnBody):
    """Learn baselines + calibrate windowed thresholds from a telemetry window.
    This is the onboarding baseline window — baselines are learned, not shipped."""
    from . import baseline_learn
    text = body.logs or "\n".join(LIVE_RAW) or (data.SAMPLE_LOGS if SEED_DEMO else "")
    res = baseline_learn.learn(text)
    if body.apply:
        res["applied"] = baseline_learn.apply(res)
        nerve_config.reload()
        data.apply_config()
        STORE.append_audit("api", "baseline.learn", f"applied; {res['counts']}")
    return res


# ----------------------------------------------------------------- segmentation assurance
@app.get("/api/segmentation/policy")
def segmentation_policy():
    """The segmentation design: zones, subnets, intended conduits, isolated zones."""
    p = data.SEGMENTATION or {}
    return {"zones": [s["zone"] for s in p.get("subnets", [])],
            "intended_conduits": p.get("intended_conduits", []),
            "isolated_zones": p.get("isolated_zones", []),
            "supported_vendors": segmentation.SUPPORTED}


@app.get("/api/segmentation/report")
def segmentation_report():
    """Assess the current firewall configs (collected, or shipped samples) against the
    design and live traffic (Intent × Permitted × Observed reconciliation)."""
    return segmentation.assess(STATE["result"], segmentation.current_configs())


@app.get("/api/segmentation/path")
def segmentation_path(src: str, dst: str):
    """Trace the permitted path src→dst back to the exact rule(s) + file + line, inside
    the three-plane model (also says whether it's approved and in use)."""
    return segmentation.path_analysis(segmentation.current_configs(), STATE["result"], src, dst)


@app.get("/api/segmentation/collector")
def segmentation_collector():
    """Scheduled-collection status (devices, cycles, last run)."""
    return {"stats": segmentation.COLLECT_STATS, "sources": segmentation._collection_sources(),
            "configs_loaded": len(segmentation.current_configs())}


@app.post("/api/segmentation/collect", dependencies=[Depends(security.require_role("admin"))])
def segmentation_collect_and_publish():
    """Force one config-collection cycle and refresh the live incident timeline."""
    out = segmentation.collect_once()
    out["timeline_published"] = _publish_segmentation_timeline()
    return out


@app.get("/api/segmentation/remediations")
def segmentation_remediations():
    """OT-safe, tiered remediations for the current findings — boundary actions at the
    IT/OT conduit, never a controller write (honours the safety invariants)."""
    rep = segmentation.assess(STATE["result"], segmentation.current_configs())
    return {"score": rep["score"], "grade": rep["grade"], "remediations": rep["remediations"]}


def _publish_segmentation_timeline():
    """Publish active segmentation violations onto the live event stream so they land
    on the incident timeline alongside engine detections. Thread-safe, best-effort."""
    try:
        rep = segmentation.assess(STATE.get("result") or {}, segmentation.current_configs())
    except Exception:
        return 0
    n = 0
    for ev in rep.get("timeline", []):
        ingest.HUB.publish({"type": "segmentation", "kind": "violation", **ev})
        n += 1
    if n:
        STORE.append_audit("segmentation", "timeline.publish", f"{n} violation(s) to live timeline")
    return n


@app.get("/api/segmentation/cleanup")
def segmentation_cleanup():
    """Safe, tier-0 rule-hygiene removals (shadowed/redundant and dead rules). Each
    names the rule — and, for a shadow, the exact covering rule — with file:line."""
    rep = segmentation.assess(STATE["result"], segmentation.current_configs())
    return {"score": rep["score"], "grade": rep["grade"], "count": len(rep["cleanup"]),
            "cleanup": rep["cleanup"]}


@app.get("/api/segmentation/timeline")
def segmentation_timeline():
    """Active segmentation violations as incident-timeline events — the same live SOC
    timeline every RAT Flea Cortex detection flows into (not a separate silo)."""
    rep = segmentation.assess(STATE["result"], segmentation.current_configs())
    return {"score": rep["score"], "grade": rep["grade"], "count": len(rep["timeline"]),
            "events": rep["timeline"]}


@app.get("/api/segmentation/drift")
def segmentation_drift():
    """Segmentation-posture drift since the baseline (new violations, resolved,
    new/removed permitted paths) — continuous, not point-in-time."""
    rep = segmentation.assess(STATE["result"], segmentation.current_configs())
    return segmentation.drift(rep)


@app.post("/api/segmentation/baseline", dependencies=[Depends(security.require_role("analyst"))])
def segmentation_baseline():
    """Set the current posture as the drift baseline."""
    rep = segmentation.assess(STATE["result"], segmentation.current_configs())
    return segmentation.set_baseline(rep)


class SegAssessBody(BaseModel):
    configs: list                    # [{vendor, name, text} | {vendor, name, payload}]


@app.post("/api/segmentation/assess", dependencies=[Depends(security.require_role("analyst"))])
def segmentation_assess(body: SegAssessBody):
    """Assess uploaded firewall/router/switch configs against the design and live traffic."""
    try:
        rep = segmentation.assess(STATE["result"], body.configs)
    except ValueError as e:
        raise HTTPException(400, str(e))
    STORE.append_audit("api", "segmentation.assess", f"{len(body.configs)} config(s), score={rep['score']}")
    return rep


# ----------------------------------------------------------------- reports
@app.get("/api/reports/{report_type}")
def report(report_type: str, period: str = "Weekly", fmt: str = "json"):
    valid = {"executive", "compliance", "incidents"}
    if report_type not in valid:
        raise HTTPException(400, f"report_type must be one of {sorted(valid)}")
    if fmt == "markdown":
        return PlainTextResponse(reports.report_markdown(report_type, period, STATE["result"]))
    if fmt == "csv":
        return PlainTextResponse(reports.report_csv(report_type, period, STATE["result"]), media_type="text/csv")
    return reports.report_json(report_type, period, STATE["result"])


# ----------------------------------------------------------------- ingest
@app.post("/api/ingest", dependencies=[Depends(security.require_role("responder"))])
def ingest_logs(body: IngestBody):
    STATE["raw"] = body.logs if body.replace else STATE["raw"] + "\n" + body.logs
    STATE["scenario"] = "custom"
    r = _run()
    return {"events": len(r["events"]), "unparsed": len(r["bad"]),
            "alerts": len(r["alerts"]), "incidents": len(r["incidents"])}


@app.get("/api/scenarios")
def scenarios_list():
    return [{"key": k, "name": v["name"]} for k, v in data.SCENARIOS.items()]


@app.post("/api/scenario/{key}", dependencies=[Depends(security.require_role("responder"))])
def load_scenario(key: str):
    if key not in data.SCENARIOS:
        raise HTTPException(404, "unknown scenario")
    STATE["raw"] = data.SCENARIOS[key]["logs"]
    STATE["scenario"] = key
    r = _run()
    STORE.append_audit("api", "scenario.load", key)
    return {"scenario": key, "events": len(r["events"]), "alerts": len(r["alerts"]), "incidents": len(r["incidents"])}


@app.post("/api/ask", dependencies=[Depends(security.require_role("analyst"))])
def ask(body: AskBody):
    """Cortex Copilot — ask about incidents, alerts, threats or an asset."""
    return agent.answer(body.question, STATE["result"], STATE.get("scenario"))


# ----------------------------------------------------------------- threat intel
@app.get("/api/intel")
def intel_summary():
    """Threat-intel posture: indicators, feeds, actor map, coverage + enrichment."""
    return intel.snapshot(STATE["result"])


@app.get("/api/intel/coverage")
def intel_coverage():
    """ATT&CK-for-ICS and threat-informed-defense coverage (the coverage score)."""
    return intel.coverage()


@app.get("/api/intel/advisories")
def intel_advisories():
    """Asset-aware advisory correlation: curated open intel (CISA KEV, ICS/vendor advisories)
    turned into risk specific to the customer's OWN discovered assets, ranked by criticality
    and exposure, with product vs same-vendor match confidence. No original-research claim."""
    return intel.asset_advisories(STATE["result"])


@app.get("/api/intel/attribution")
def intel_attribution():
    """Actors attributed to the current detections, by ATT&CK-for-ICS technique."""
    return {"attribution": intel.attribution(STATE["result"]["alerts"])}


class MatchBody(BaseModel):
    text: str


@app.post("/api/intel/match", dependencies=[Depends(security.require_role("analyst"))])
def intel_match(body: MatchBody):
    """Match arbitrary text (a log line, a field) against the indicator set."""
    return {"matches": intel.match_text(body.text)}


@app.post("/api/intel/refresh", dependencies=[Depends(security.require_role("admin"))])
def intel_refresh():
    """Force one threat-intel feed-refresh cycle (loads STIX/TAXII/MISP feeds)."""
    return intel.refresh_once()


class FeedLoadBody(BaseModel):
    type: str = "stix"               # stix | taxii | misp
    name: str = ""                   # optional feed name
    content: str = ""                # a STIX bundle / TAXII envelope / MISP export (JSON)


@app.post("/api/intel/feeds/load", dependencies=[Depends(security.require_role("admin"))])
def intel_feed_load(body: FeedLoadBody):
    """Push a STIX 2.x bundle, TAXII 2.1 envelope, or MISP export; its indicators are
    parsed and merged into the live intel set (air-gapped-safe — no outbound needed)."""
    feed = {"name": body.name or body.type, "type": body.type}
    res = intel.load_feed(feed, content=body.content or None)
    STORE.append_audit("api", "intel.feed.load", f"{body.type}: +{res.get('added', 0)}")
    return res


@app.get("/api/intel/feeds")
def intel_feeds():
    """Configured feeds + their last-refresh status."""
    return {"feeds": intel.feeds(), "scheduler": intel.STATS,
            "supported_loaders": __import__("app.feeds", fromlist=["SUPPORTED"]).SUPPORTED,
            "indicators": len(intel.indicators())}


# ----------------------------------------------------------------- NLQ hunting
@app.get("/api/hunt", dependencies=[Depends(security.require_role("analyst"))])
def hunt_run(q: str, limit: int = 100):
    """Natural-language hunt over the current analysis (alerts, events, assets)."""
    return hunt.run(q, STATE["result"], limit)


@app.get("/api/hunt/library")
def hunt_library():
    """Prebuilt + saved hunts."""
    return {"hunts": hunt.library()}


class SaveHuntBody(BaseModel):
    name: str
    q: str


@app.post("/api/hunt/save", dependencies=[Depends(security.require_role("analyst"))])
def hunt_save(body: SaveHuntBody):
    """Save a hunt to the library."""
    return hunt.save(body.name, body.q)


@app.post("/api/reset", dependencies=[Depends(security.require_role("responder"))])
def reset():
    STATE["raw"] = data.SAMPLE_LOGS if SEED_DEMO else ""
    STATE["scenario"] = (nerve_config.ENGINE_default() or "water-intrusion") if SEED_DEMO else "fresh"
    _run()
    return {"status": "reset to demo scenario"}


# ----------------------------------------------------------------- platform config
# The unified config is the single source of truth. These endpoints let the
# console render from it and let an LLM / automation update the RAT Flea Cortex engine.
class UpdateBody(BaseModel):
    target: str                      # rules | playbooks | connectors | scenarios
    item: dict                       # the new/updated definition


@app.get("/api/config")
def get_config():
    """Public platform config for the console (branding, feature flags, plugins)."""
    return nerve_config.public_config()


@app.get("/api/connectors")
def connectors():
    """Connector / plugin registry (the marketplace catalog)."""
    return [{"category": c[0], "name": c[1], "direction": c[2], "method": c[3], "status": c[4]}
            for c in data_connectors()]


def data_connectors():
    return nerve_config.CONNECTORS


@app.get("/api/engine/rules")
def engine_rules():
    """The live detection-rule set the engine is running (from config)."""
    return {"count": len(data.RULES), "engines": nerve_config.ENGINE.get("detection_engines", []),
            "rules": data.RULES}


@app.post("/api/engine/update", dependencies=[Depends(security.require_role("admin"))])
def engine_update(body: UpdateBody):
    """Update the RAT Flea Cortex engine from config — the LLM / automation hook.

    Add or change a rule, playbook, connector or scenario. The change is
    schema-validated, written to the unified config, and hot-loaded so the
    engine runs it immediately. Safety-critical fields cannot be weakened here.
    """
    try:
        res = nerve_config.update(body.target, body.item)
    except nerve_config.UpdateError as e:
        raise HTTPException(400, str(e))
    data.apply_config()              # re-point the engine data at the new config
    r = _run()                       # re-run analysis with the updated engine
    STORE.append_audit("api", f"engine.update:{body.target}", str(res.get("id", "")))
    res.update({"rules": len(data.RULES), "alerts": len(r["alerts"]),
                "incidents": len(r["incidents"])})
    return res


@app.post("/api/engine/reload", dependencies=[Depends(security.require_role("admin"))])
def engine_reload():
    """Reload the whole unified config from disk and re-run analysis."""
    nerve_config.load()
    data.apply_config()
    r = _run()
    STORE.append_audit("api", "engine.reload", f"rules={len(data.RULES)}")
    return {"status": "reloaded", "rules": len(data.RULES),
            "connectors": len(nerve_config.CONNECTORS), "scenarios": len(data.SCENARIOS),
            "alerts": len(r["alerts"]), "incidents": len(r["incidents"])}


# ----------------------------------------------------------------- hyperautomation
@app.get("/api/automation/workflows")
def workflows():
    return data.WORKFLOWS


@app.get("/api/automation/triggers")
def triggers():
    return data.TRIGGERS


@app.get("/api/automation/integrations")
def integrations():
    flat = sum(len(v) for v in data.INTEGRATIONS.values())
    return {"count": flat, "catalog": data.INTEGRATIONS}


# ----------------------------------------------------------------- authentication (GUI/API login)
class LoginBody(BaseModel):
    username: str
    password: str


def _client_ip(request: Request) -> str:
    return (request.client.host if request.client else "") or "?"


@app.get("/api/auth/providers")
def auth_providers():
    """What the login page should render (local form, SSO button, demo button)."""
    return auth.providers()


@app.post("/api/auth/login")
def auth_login(body: LoginBody, request: Request):
    """Exchange username + password for a signed JWT session token."""
    try:
        user = auth.authenticate(body.username, body.password, client=_client_ip(request))
    except PermissionError as e:
        raise HTTPException(status_code=429, detail=str(e))
    if not user:
        STORE.append_audit("auth", "login.fail", f"user={body.username[:40]}")
        raise HTTPException(status_code=401, detail="invalid username or password")
    tok = auth.issue_token(user, via="local")
    STORE.append_audit(user["username"], "login.ok", f"role={user['role']}")
    return tok


@app.post("/api/auth/demo")
def auth_demo():
    """One-click read-only demo session for customer walkthroughs (if enabled)."""
    if not auth.demo_enabled():
        raise HTTPException(status_code=404, detail="demo login is disabled")
    tok = auth.issue_token(auth.demo_user(), via="demo")
    STORE.append_audit("demo", "login.demo", "role=viewer")
    return tok


@app.get("/api/auth/me")
def auth_me(authorization: str = Header(None)):
    """Return the current session's identity (decoded from the Bearer token)."""
    tok = authorization[7:].strip() if authorization and authorization.lower().startswith("bearer ") else ""
    p = auth.decode_token(tok) if tok else None
    if not p:
        raise HTTPException(status_code=401, detail="no valid session")
    return {"username": p.get("sub"), "name": p.get("name"), "email": p.get("email"),
            "role": p.get("role"), "via": p.get("via"),
            "permissions": (nerve_config.SECURITY.get("auth", {}).get("rbac", {}) or {}).get(p.get("role"), [])}


@app.post("/api/auth/logout")
def auth_logout():
    """Stateless logout — the client discards the token. (Short TTLs bound exposure.)"""
    return {"ok": True}


@app.get("/api/auth/oidc/login")
def auth_oidc_login():
    """Begin the enterprise SSO (OIDC) authorization-code flow."""
    if not auth.oidc_enabled():
        raise HTTPException(status_code=404, detail="SSO is not configured")
    state = secrets.token_urlsafe(24)
    url = auth.oidc_authorize_url(state)
    resp = RedirectResponse(url, status_code=302)
    resp.set_cookie("nerve_oidc_state", state, max_age=600, httponly=True, samesite="lax", secure=True)
    return resp


@app.get("/api/auth/oidc/callback")
def auth_oidc_callback(code: str = "", state: str = "", request: Request = None):
    """SSO callback — exchange the code, mint a RAT Flea Cortex session, hand it to the GUI."""
    if not auth.oidc_enabled():
        raise HTTPException(status_code=404, detail="SSO is not configured")
    expect = request.cookies.get("nerve_oidc_state") if request else None
    if not code or not state or (expect and state != expect):
        raise HTTPException(status_code=400, detail="invalid SSO state")
    try:
        user = auth.oidc_exchange(code)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"SSO exchange failed: {e}")
    tok = auth.issue_token(user, via="sso")
    STORE.append_audit(user.get("username", "sso"), "login.sso", f"role={user.get('role')}")
    # hand the token to the GUI via URL fragment (never logged, not sent to the server)
    return RedirectResponse(f"/login#sso_token={tok['token']}", status_code=302)


# ----------------------------------------------------------------- static demo UI
def _find_frontend():
    here = os.path.dirname(__file__)
    for cand in (os.environ.get("FRONTEND_DIR"),
                 os.path.join(here, "..", "..", "frontend"),  # repo layout
                 os.path.join(here, "..", "frontend")):        # container layout (/srv)
        if cand and os.path.isdir(cand):
            return os.path.abspath(cand)
    return None


_FRONTEND = _find_frontend()
if _FRONTEND:
    @app.get("/")
    def home():
        return FileResponse(os.path.join(_FRONTEND, "index.html"))

    @app.get("/login")
    def login_page():
        p = os.path.join(_FRONTEND, "login.html")
        return FileResponse(p) if os.path.exists(p) else FileResponse(os.path.join(_FRONTEND, "index.html"))

    app.mount("/app", StaticFiles(directory=_FRONTEND, html=True), name="frontend")
