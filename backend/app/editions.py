# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — edition entitlements (open-core).

Single source of truth for which capabilities belong to the **Community** edition
(Apache-2.0, free) and which belong to the **Enterprise** edition. The Community
console still *lists* the Enterprise features — locked — so operators can see
exactly what the upgrade unlocks. That visibility is the top of the funnel.

Edition resolves, in order:
  1. env  NERVE_EDITION           (Community | Enterprise)
  2. product.edition in config    (config/nerve.config.yaml)
  3. "Community"

An Enterprise build may also carry a licence key (env NERVE_LICENSE_KEY); its
presence is reported in status() for support, but the feature gate here is the
edition itself so the demo/PoC can switch with one env var.
"""
from __future__ import annotations
import os
from . import nerve_config

COMMUNITY = "Community"
ENTERPRISE = "Enterprise"

# ---------------------------------------------------------------- catalog
# Each feature: key, name, category (matches a console nav section), tier
# (P0 = build first), edition (Community core or Enterprise-only), view (console
# tab id), summary (one line), value (what-you-get bullets shown in the teaser).
FEATURES = [
    # ---- P0 Enterprise -------------------------------------------------
    {"key": "grc", "name": "Continuous Compliance & GRC", "category": "Govern",
     "tier": "P0", "edition": ENTERPRISE, "view": "grc",
     "summary": "Always-on evidence collection and audit-ready reports, pre-mapped "
                "to NERC CIP (incl. CIP-015-1), IEC 62443-3-3, NIS2, TSA and India CEA/CERT-In.",
     "value": [
         "Continuous control evidence — collected as a by-product of monitoring, hashed and time-stamped",
         "One-click audit packs for NERC CIP, IEC 62443-3-3, NIS2, TSA SD and India CEA/CERT-In",
         "Live posture score per framework with the exact control gaps called out",
         "Config & PLC-logic drift monitoring tied to the controls that require it",
         "Scheduled distribution to email / SharePoint with attestation sign-off"]},
    {"key": "fleet", "name": "Central Multi-Site Management", "category": "Operate",
     "tier": "P0", "edition": ENTERPRISE, "view": "fleet",
     "summary": "One plane over every site and sensor — hierarchical risk roll-up "
                "across the whole estate, built to scale to 100k+ assets.",
     "value": [
         "Enterprise → region → site hierarchy with per-level and rolled-up risk scoring",
         "Fleet health: every sensor, its coverage, version and backlog at a glance",
         "Cross-site incident correlation — one campaign seen across plants",
         "High-availability, horizontally-scaled ingest and storage",
         "Per-site data residency and delegated administration"]},
    {"key": "early_warning", "name": "Early Warning (OT Pre-Attack Intel)", "category": "Hunt & detect",
     "tier": "P0", "edition": ENTERPRISE, "view": "earlywarning",
     "summary": "Pre-attack intelligence that fuses active-exploitation status with your "
                "own assets, detection coverage and the process-physics consequence — ranked "
                "to show what to fix before it is weaponized against you.",
     "value": [
         "Ranked early-warning board — exploitation status × your assets × ATT&CK-ICS coverage",
         "Time-to-weaponization signal per item (active now / days–weeks / weeks–months)",
         "OT-physics consequence — the process impact if it is weaponized on that asset",
         "Pre-emptive OT-safe action per item — simulate-first, not just a ticket",
         "Sector campaign proximity and named-ICS-actor attribution",
         "Detection-gap flag where a technique would slip past current rules"]},
    {"key": "copilot", "name": "Private AI Copilot", "category": "AI SOC",
     "tier": "P0", "edition": ENTERPRISE, "view": "copilot",
     "summary": "A private, tenant-grounded AI analyst — runs on your data, with an "
                "air-gapped local-LLM option. The enterprise upgrade of Cortex AI.",
     "value": [
         "Grounded on your own assets, alerts, vulnerabilities and intel — answers cite your data",
         "Air-gapped local-LLM deployment — nothing leaves your boundary",
         "Autonomous investigation with guided, OT-safe remediation steps",
         "Natural-language hunting across the full data lake",
         "Per-tenant model isolation and full prompt/answer audit"]},

    # ---- P1 Enterprise -------------------------------------------------
    {"key": "agentic", "name": "Agentic Investigation Pipeline", "category": "AI SOC",
     "tier": "P1", "edition": ENTERPRISE, "view": "copilot",
     "summary": "A six-agent investigation pipeline (Detection → Correlation → Threat-Intel → "
                "Process-Safety → Investigation → Response) with an optional air-gapped local "
                "LLM — and a controller-write ban enforced in code, outside the model.",
     "value": [
         "Six specialised agents over your own evidence — deterministic today, LLM-assisted when you enable a local model",
         "Investigation agent writes an evidence-backed narrative with citations, not a black-box verdict",
         "Process-Safety agent flags activity that could violate process safety conditions",
         "Response Orchestrator dispositions every proposed action: Tier-2/3 need human approval",
         "Hard safety invariant — no controller write or safety change, even if the LLM proposes one",
         "Air-gapped: nothing leaves your boundary unless you point it at your own LLM endpoint"]},
    {"key": "rba", "name": "Risk-Based Alerting & Dedup", "category": "AI SOC",
     "tier": "P1", "edition": ENTERPRISE, "view": "rba",
     "summary": "Collapse the alert flood into a short, ranked list of entities that matter — "
                "risk accumulates per asset and surfaces as a notable only past a threshold.",
     "value": [
         "Per-entity risk accumulation with asset-criticality weighting (Splunk-RBA style)",
         "Dedup the raw alert flood into a handful of prioritised notables (Armis-VIPR style)",
         "Risk notables ranked, with contributing-alert and unique-technique counts",
         "Threshold-based surfacing — only entities over the risk line page the analyst",
         "Feeds Early Warning and the copilot with the real risk picture, not alert noise"]},
    {"key": "seg_ai", "name": "AI Segmentation Recommendations", "category": "Operate",
     "tier": "P1", "edition": ENTERPRISE, "view": "segai",
     "summary": "Turns Segmentation Assurance gaps into concrete least-privilege conduit rules, "
                "ranked by how many IT→OT attack paths each one cuts.",
     "value": [
         "Generated from the live attack-path graph — the fixes that cut the most routes",
         "Concrete, ready-to-review firewall rule lines with an IEC 62443 conduit mapping",
         "Risk-reduction estimate and priority (P1 now / P2 quarter / P3 backlog) per rule",
         "Hard write-lock conduits in front of safety controllers (SIS)",
         "Simulate-first, then push to the firewall — never a blind change"]},
    {"key": "ti", "name": "RAT Flea Labs Threat Intel", "category": "Hunt & detect",
     "tier": "P1", "edition": ENTERPRISE, "view": "entti",
     "summary": "Curated, OT-enriched intelligence built on open sources (CISA KEV, MITRE "
                "ATT&CK-ICS, vendor PSIRT advisories, OSINT) and your own feeds — deduped, "
                "prioritised by real-world exploitability and mapped to live detection coverage.",
     "value": [
         "Aggregates and dedupes open feeds (CISA KEV, MITRE ATT&CK-ICS, vendor PSIRTs, OSINT) into one OT view",
         "Exploit / KEV prioritisation — what is actively weaponised, mapped to your assets",
         "OT threat cards compiled from public reporting, mapped to live detection coverage",
         "Sector tagging (power, water, rail, manufacturing)",
         "Curated updates on top of the raw STIX/TAXII/MISP ingest Community already has"]},
    {"key": "siemxdr", "name": "SIEM / XDR Bridge", "category": "Integrate",
     "tier": "P1", "edition": ENTERPRISE, "view": "siemxdr",
     "summary": "Bi-directional connectors to Splunk, Microsoft Sentinel, Chronicle, "
                "QRadar and CrowdStrike — be the OT layer of the enterprise SOC.",
     "value": [
         "Two-way sync of OT alerts, assets and incidents with the enterprise SIEM",
         "Pre-built content packs (analytics, dashboards, ATT&CK-for-ICS mappings)",
         "Write OT context onto IT incidents and pull IT context back",
         "Normalised OCSF/ECS export with guaranteed delivery",
         "Certified apps for Splunk, Sentinel, Chronicle, QRadar, CrowdStrike"]},
    {"key": "pra", "name": "Privileged Remote Access", "category": "Operate",
     "tier": "P1", "edition": ENTERPRISE, "view": "pra",
     "summary": "Identity-driven, VPN-less remote access to OT with MFA and full "
                "session recording — vendor and engineer access without the risk.",
     "value": [
         "Least-privilege, time-boxed access to specific assets — no flat VPN",
         "MFA and identity-provider integration for every session",
         "Full session recording and keystroke/file-transfer audit",
         "Just-in-time approval workflow with an OT owner in the loop",
         "Works for third-party vendors without touching your network design"]},
    {"key": "exposure", "name": "Exposure & Attack Paths", "category": "Assets & exposure",
     "tier": "P1", "edition": ENTERPRISE, "view": "exposure",
     "summary": "Unify vulnerability, exposure and IT→OT attack-path analysis with "
                "business-risk prioritisation — powered by NERVE OT-ASM.",
     "value": [
         "IT→OT attack-path mapping — see how an attacker reaches a controller",
         "Business-risk scoring that ranks what to fix first, not just CVSS",
         "Exposure from identity, internet-facing assets and misconfig, in one graph",
         "Choke-point analysis — the few fixes that cut the most paths",
         "Shared asset graph with NERVE OT-ASM / NERVE Scanner"]},
]

# A few Community anchors so the Editions compare table reads as a real comparison.
COMMUNITY_HIGHLIGHTS = [
    "812-protocol recognition + deep DPI",
    "8 detection engines · 261 detections",
    "Full ATT&CK-for-ICS coverage",
    "NERVE-PS passive sensor",
    "Segmentation Assurance",
    "Cortex AI (agentic investigation)",
    "STIX / TAXII / MISP intel ingest",
    "Compliance export (single site)",
    "OIDC SSO · 4-role RBAC",
    "Tiered hot/cold storage",
]

_BY_KEY = {f["key"]: f for f in FEATURES}


# ---------------------------------------------------------------- resolve
def edition() -> str:
    env = os.environ.get("NERVE_EDITION")
    if env:
        return ENTERPRISE if env.strip().lower().startswith("ent") else COMMUNITY
    prod = (getattr(nerve_config, "PRODUCT", {}) or {}).get("edition", COMMUNITY)
    return ENTERPRISE if str(prod).strip().lower().startswith("ent") else COMMUNITY


def is_enterprise() -> bool:
    return edition() == ENTERPRISE


def licensed() -> bool:
    """Whether an Enterprise licence key is present (metadata only)."""
    return bool(os.environ.get("NERVE_LICENSE_KEY"))


def feature(key: str) -> dict:
    return _BY_KEY.get(key, {})


def enabled(key: str) -> bool:
    """A Community feature is always on; an Enterprise feature only on Enterprise."""
    f = _BY_KEY.get(key)
    if not f:
        return False
    if f["edition"] == COMMUNITY:
        return True
    return is_enterprise()


def locked_payload(key: str) -> dict:
    """The teaser the Community console renders in place of the real feature."""
    f = _BY_KEY.get(key, {})
    return {
        "edition_locked": True,
        "feature": key,
        "name": f.get("name", key),
        "category": f.get("category", ""),
        "tier": f.get("tier", ""),
        "edition_required": ENTERPRISE,
        "current_edition": edition(),
        "summary": f.get("summary", ""),
        "value": f.get("value", []),
        "cta": {"label": "Unlock in Enterprise", "contact": "sales@nervesecu.co.in",
                "site": "https://nervesecu.co.in"},
    }


def gate(key: str):
    """Return None if the feature is available, else the locked teaser payload.

    Routes call this first: `g = editions.gate("grc"); if g: return g`.
    Enterprise features therefore respond 200 with a teaser in Community, so the
    console can show what the upgrade unlocks rather than a dead 403.
    """
    return None if enabled(key) else locked_payload(key)


def catalog() -> dict:
    """Full edition catalog for GET /api/editions and the console Editions view."""
    feats = []
    for f in FEATURES:
        feats.append({
            "key": f["key"], "name": f["name"], "category": f["category"],
            "tier": f["tier"], "edition": f["edition"], "view": f["view"],
            "summary": f["summary"], "value": f["value"],
            "locked": not enabled(f["key"]),
        })
    return {
        "edition": edition(),
        "is_enterprise": is_enterprise(),
        "licensed": licensed(),
        "community_highlights": COMMUNITY_HIGHLIGHTS,
        "features": feats,
        "counts": {
            "enterprise_total": sum(1 for f in FEATURES if f["edition"] == ENTERPRISE),
            "unlocked": sum(1 for f in FEATURES if enabled(f["key"])),
            "p0": sum(1 for f in FEATURES if f["tier"] == "P0"),
            "p1": sum(1 for f in FEATURES if f["tier"] == "P1"),
        },
        "upgrade": {"contact": "sales@nervesecu.co.in", "site": "https://nervesecu.co.in"},
    }


def status() -> dict:
    return {"edition": edition(), "is_enterprise": is_enterprise(),
            "licensed": licensed(),
            "enterprise_features": [f["key"] for f in FEATURES if f["edition"] == ENTERPRISE],
            "unlocked": [f["key"] for f in FEATURES if enabled(f["key"])]}
