# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Early Warning (OT Pre-Attack Intelligence).

Enterprise capability. Where the market's "early warning" (Armis Centrix, Claroty
exposure) stops at *"this CVE is being weaponized,"* this engine adds the two things
only an OT-native, response-capable platform can:

  1. **OT-physics consequence** — not just "exploitable," but what happens to the
     *process* if it is weaponized on this specific asset.
  2. **The pre-emptive OT-safe action** — a simulate-first mitigation the operator
     can take *before* the attack, not just a ticket.

It fuses signals the platform already holds:
  active-exploitation intel (CISA KEV / STIX-TAXII exploit status + named ICS actors)
    × the customer's asset inventory (vendor / product / Purdue level / exposure)
    × ATT&CK-for-ICS detection coverage (do we already catch the technique?)
    × sector campaign proximity
    × the physics/consequence model
into a ranked board with a time-to-weaponization signal.

The curated SIGNALS below are illustrative OT intelligence for the demo/showcase; in
an Enterprise deployment they are driven by curated open-source intelligence
(CISA KEV, MITRE ATT&CK-ICS, vendor advisories) and the customer's STIX/TAXII/MISP ingest. Nothing here contacts the network.
"""
from __future__ import annotations
from typing import Any

from . import data, inventory

# --- exploitation-maturity → base urgency + time-to-weaponization band ----------
_MATURITY = {
    "weaponized": (38, "Active now"),      # exploited in the wild
    "poc":        (22, "Days – weeks"),    # public PoC / imminent weaponization
    "chatter":    (10, "Weeks – months"),  # actor interest / pre-exploit chatter
}

# ATT&CK-for-ICS tactics our 261 detections cover least well (from the live coverage
# analysis) — a signal whose technique sits here is flagged as a detection GAP.
_WEAK_TACTICS = {"Collection", "Evasion", "Execution"}

# --- curated OT pre-attack signals ----------------------------------------------
# match: (field, needle) tuples ANDed against each asset (substring, case-insensitive;
# "exposed"/"kev" are truthy numeric checks). consequence severity 1–4.
SIGNALS = [
    {"id": "EW-ENGWS-TIA", "cve": "CVE-2026-XXXX (Siemens TIA/S7)", "actor": "AZURITE",
     "campaign": "Engineering-workstation pre-positioning", "sectors": ["Manufacturing", "Energy"],
     "maturity": "weaponized", "match": [("vendor", "siemens")], "role_any": ["engineering", "plc"],
     "technique": "T0843 Program Download", "tactic": "Lateral Movement", "sev": 4,
     "consequence": "Unauthorized logic download could drive the controller to an unsafe state (uncommanded actuation, bypassed interlock).",
     "action": "Enforce the engineering-host allow-list and block program-download from any non-ENG host; simulate the rule, then arm it.",
     "tier": "SOC analyst + OT owner"},
    {"id": "EW-M580-UMAS", "cve": "CVE-2026-XXXX (Schneider Modicon UMAS)", "actor": "BAUXITE",
     "campaign": "Modicon UMAS auth-bypass writes", "sectors": ["Water", "Energy"],
     "maturity": "weaponized", "match": [("vendor", "schneider")], "sev": 4,
     "technique": "T0836 Modify Parameter", "tactic": "Impair Process Control",
     "consequence": "Setpoint/tasking manipulation on the boiler PLC risks a pressure/level excursion before the SIS trips.",
     "action": "Block UMAS write function codes from non-engineering sources; alert on any Modbus write to the boiler PLC.",
     "tier": "SOC lead + plant safety engineer - recommend only"},
    {"id": "EW-SIS-TRICON", "cve": "TRITON-class SIS targeting", "actor": "SANDWORM",
     "campaign": "Safety-instrumented-system defeat", "sectors": ["Energy", "Oil & gas"],
     "maturity": "chatter", "match": [("vendor", "triconex")], "sev": 4,
     "technique": "T0880 Loss of Safety", "tactic": "Inhibit Response Function",
     "consequence": "Tampering with the SIS removes the last line of protection — loss of the safety function during an excursion.",
     "action": "Enforce key-switch RUN/PROGRAM state, alert on ANY write to the safety controller, and require two-person approval.",
     "tier": "SOC lead + plant safety engineer - recommend only"},
    {"id": "EW-RA-EDGE", "cve": "CVE-2026-XXXX (remote-access edge)", "actor": "SYLVANITE",
     "campaign": "Edge/remote-access access-brokering to VOLTZITE", "sectors": ["Energy", "Water"],
     "maturity": "weaponized", "match": [("exposed", 1)], "role_any": ["jump", "gateway", "remote"],
     "technique": "T0886 Remote Services", "tactic": "Initial Access", "sev": 3,
     "consequence": "A foothold on the exposed access layer is the broker's hand-off point into the OT network.",
     "action": "Require MFA + session recording on the jump host, geo-restrict sources, and drop stale sessions.",
     "tier": "SOC analyst + OT owner"},
    {"id": "EW-HIST-EXFIL", "cve": "Historian data-exfil tradecraft", "actor": "AZURITE",
     "campaign": "Operational-data theft for disruption planning", "sectors": ["Manufacturing", "Energy"],
     "maturity": "poc", "match": [("role", "historian")], "sev": 2,
     "technique": "T0811 Data from Repositories", "tactic": "Collection",
     "consequence": "Stolen process history gives the adversary the recipe to make a future disruption look normal.",
     "action": "Lock historian egress to approved destinations and alert on bulk reads outside the reporting window.",
     "tier": "Autonomous (1 analyst can override)"},
    {"id": "EW-IIOT-OTA", "cve": "CVE-2026-XXXX (IIoT gateway)", "actor": "Botnet (Mirai-class)",
     "campaign": "Edge-gateway recruitment + OTA abuse", "sectors": ["Manufacturing", "Water"],
     "maturity": "weaponized", "match": [("role", "iiot"), ("exposed", 1)], "sev": 3,
     "technique": "T0873 Firmware", "tactic": "Persistence",
     "consequence": "An unapproved OTA image on the telemetry gateway persists below the OS and survives a rebuild.",
     "action": "Block OTA from unapproved sources, pin firmware hashes, and segment the gateway VLAN.",
     "tier": "SOC analyst + OT owner"},
    {"id": "EW-IOT-CAM", "cve": "KEV (IP camera)", "actor": "Botnet (Mirai-class)",
     "campaign": "Exposed-IoT recruitment", "sectors": ["Manufacturing", "Water", "Energy"],
     "maturity": "weaponized", "match": [("role", "camera"), ("exposed", 1)], "sev": 2,
     "technique": "T0842 Rogue Device", "tactic": "Evasion",
     "consequence": "A hijacked camera is a quiet pivot and a DDoS node inside the plant network.",
     "action": "Move IoT onto an isolated VLAN, patch the KEV, and block outbound C2 ports.",
     "tier": "Autonomous (1 analyst can override)"},
    {"id": "EW-RTU-ELEC", "cve": "CVE-2026-XXXX (SEL RTU)", "actor": "VOLTZITE",
     "campaign": "Electric-sector control manipulation", "sectors": ["Energy"],
     "maturity": "chatter", "match": [("role", "rtu")], "sev": 4,
     "technique": "T0855 Unauthorized Command", "tactic": "Impair Process Control",
     "consequence": "An unauthorized breaker/control operation on the substation RTU can shed or island load.",
     "action": "Allow-list the RTU command set, alert on off-schedule control, and require OT-owner approval.",
     "tier": "SOC lead + plant safety engineer - recommend only"},
]

_SEVW = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}


def _assets(result=None):
    return inventory.current(result) or []


def _matches(asset: dict, sig: dict) -> bool:
    for field, needle in sig.get("match", []):
        v = asset.get(field)
        if field in ("exposed", "kev"):
            if not (v and int(v) >= int(needle)):
                return False
        else:
            if needle.lower() not in str(v or "").lower():
                return False
    if sig.get("role_any"):
        role = str(asset.get("role", "")).lower()
        if not any(r in role for r in sig["role_any"]):
            return False
    return True


def _score(asset: dict, sig: dict, covered: bool, sector_hit: bool) -> int:
    base, _band = _MATURITY[sig["maturity"]]   # weaponized 38 / poc 22 / chatter 10
    s = base
    s += int(asset.get("crit", 1)) * 5         # asset criticality (1–5 → 5–25)
    s += 8 if asset.get("exposed") else 0       # internet/segment exposure
    s += 6 if asset.get("kev") else 0           # already carries a KEV
    s += sig.get("sev", 1) * 6                  # process-consequence severity (6–24)
    s += 10 if not covered else 0               # detection gap raises urgency
    s += 8 if sector_hit else 0                 # a campaign is near your sector
    return max(0, min(100, s))


def _band(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 62:
        return "High"
    if score >= 42:
        return "Elevated"
    return "Guarded"


def _covered(sig: dict) -> bool:
    """Is the technique's tactic in our strong-coverage set? Weak tactics → gap."""
    return sig.get("tactic") not in _WEAK_TACTICS


def _sectors() -> set[str]:
    out = set()
    for s in (data.SECTORS or []):
        name = s.get("name") if isinstance(s, dict) else s
        if name:
            out.add(str(name))
    return out


def items(result: Any = None) -> list[dict]:
    """The ranked early-warning board: one entry per (signal × matched asset)."""
    our_sectors = _sectors()
    out: list[dict] = []
    for sig in SIGNALS:
        covered = _covered(sig)
        sector_hit = bool(set(sig.get("sectors", [])) & our_sectors) if our_sectors else bool(sig.get("sectors"))
        for a in _assets(result):
            if not _matches(a, sig):
                continue
            score = _score(a, sig, covered, sector_hit)
            out.append({
                "id": f"{sig['id']}::{a['name']}",
                "signal": sig["id"],
                "asset": a["name"], "asset_role": a.get("role", ""),
                "asset_level": a.get("level"), "asset_vendor": a.get("vendor", ""),
                "exposed": bool(a.get("exposed")), "kev": int(a.get("kev", 0) or 0),
                "cve": sig["cve"], "actor": sig["actor"], "campaign": sig["campaign"],
                "maturity": sig["maturity"],
                "time_to_weaponization": _MATURITY[sig["maturity"]][1],
                "technique": sig["technique"], "tactic": sig["tactic"],
                "consequence": sig["consequence"],
                "consequence_severity": _SEVW.get(sig["sev"], "Medium"),
                "detection": "Ready" if covered else "Gap",
                "sector_proximity": sector_hit,
                "action": sig["action"], "action_tier": sig["tier"],
                "score": score, "band": _band(score),
            })
    out.sort(key=lambda x: x["score"], reverse=True)
    return out


def summary(result: Any = None) -> dict:
    """Early Warning board + headline stats for GET /api/earlywarning."""
    brd = items(result)
    bands = {b: sum(1 for x in brd if x["band"] == b) for b in ("Critical", "High", "Elevated", "Guarded")}
    return {
        "generated": True,
        "headline": {
            "active_now": sum(1 for x in brd if x["maturity"] == "weaponized"),
            "detection_gaps": sum(1 for x in brd if x["detection"] == "Gap"),
            "assets_at_risk": len({x["asset"] for x in brd}),
            "top_score": brd[0]["score"] if brd else 0,
        },
        "bands": bands,
        "board": brd,
        "note": "Pre-attack intelligence fused from exploitation status × your assets × "
                "ATT&CK-for-ICS coverage × sector proximity × process-physics consequence.",
    }
