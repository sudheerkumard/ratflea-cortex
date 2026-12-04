# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Segmentation Assurance — RAT Flea Cortex's own concept, not a config-only validator.

A configuration-only tool answers one question: *what do my firewall rules
permit?* That is a single plane of truth. RAT Flea Cortex triangulates THREE and
reconciles them:

  INTENT    — the zone-to-zone flows the design actually approves (policy.yaml)
  PERMITTED — what the device configs (firewall/router/switch) really allow
  OBSERVED  — what traffic has actually crossed, from the live RAT Flea Cortex engine

Every gap between two planes is a finding with a specific, actionable meaning:

  observed & not intended   -> an active breach of the segmentation design
  observed & not permitted  -> config drift / a shadow path no rule explains
  permitted & not intended  -> latent exposure the design never approved
  permitted into an isolated/safety zone -> critical, by definition
  intended & not permitted  -> an operational gap (design wants it, config blocks)
  permitted & never observed -> a dead rule / unnecessary attack surface
  overly broad rule (any/any) -> rule hygiene

The three-way reconciliation is the thing a config-only validator cannot
produce: it can tell you a path is *allowed*, but not whether it is *approved*
or *in use*. RAT Flea Cortex can, because it already owns the observed plane.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone

from . import data
from . import nerve_config


def _policy() -> dict:
    return getattr(data, "SEGMENTATION", {}) or {}


# --------------------------------------------------------------------------- config parsers
def _obj_map(text: str) -> dict:
    """Palo Alto address objects: 'set address NAME ip-netmask CIDR'."""
    out = {}
    for m in re.finditer(r'set address (\S+) ip-netmask (\S+)', text):
        out[m.group(1)] = m.group(2)
    return out


def parse_paloalto(text: str, fname: str = "paloalto") -> list:
    objs = _obj_map(text)
    rules = []
    for i, ln in enumerate(text.splitlines()):
        if "rulebase security rules" not in ln:
            continue
        name = (re.search(r'rules "([^"]+)"', ln) or re.search(r'rules (\S+)', ln))
        name = name.group(1) if name else "(unnamed)"

        def tok(key):
            m = re.search(rf'\b{key} (\S+)', ln)
            return m.group(1) if m else None
        src = objs.get(tok("source"), tok("source")) or "any"
        dst = objs.get(tok("destination"), tok("destination")) or "any"
        svc = tok("service") or "any"
        act = (tok("action") or "allow").lower()
        rules.append({"name": name, "action": "allow" if act in ("allow", "permit") else "deny",
                      "src": src, "dst": dst, "service": svc, "vendor": "paloalto",
                      "file": fname, "line": i + 1, "raw": ln.strip()})
    return rules


def _asa_addr(toks: list, i: int):
    """Consume a Cisco ASA address spec; return (cidr_or_any, next_index)."""
    t = toks[i]
    if t == "any":
        return "any", i + 1
    if t == "host":
        return f"{toks[i+1]}/32", i + 2
    # NET MASK
    try:
        net = ipaddress.ip_network(f"{toks[i]}/{toks[i+1]}", strict=False)
        return str(net), i + 2
    except (ValueError, IndexError):
        return "any", i + 1


def parse_cisco_asa(text: str, fname: str = "cisco-asa") -> list:
    rules = []
    for i, ln in enumerate(text.splitlines()):
        s = ln.strip()
        if not s.startswith("access-list") or "extended" not in s:
            continue
        t = s.split()
        try:
            acl = t[1]
            j = t.index("extended")
            action = t[j + 1]              # permit | deny
            proto = t[j + 2]               # ip | tcp | udp ...
            src, k = _asa_addr(t, j + 3)
            dst, k = _asa_addr(t, k)
            svc = proto
            if k < len(t) and t[k] == "eq":
                svc = f"{proto}/{t[k+1]}"
        except (ValueError, IndexError):
            continue
        rules.append({"name": f"{acl}", "action": "allow" if action == "permit" else "deny",
                      "src": src, "dst": dst, "service": svc, "vendor": "cisco-asa",
                      "file": fname, "line": i + 1, "raw": s})
    return rules


def _mask_to_cidr(ip, mask):
    try:
        return str(ipaddress.ip_network(f"{ip}/{mask}", strict=False))
    except ValueError:
        return None


def parse_fortinet(text: str, fname: str = "fortinet") -> list:
    """FortiGate: 'config firewall address' objects + 'config firewall policy' blocks."""
    lines = text.splitlines()
    addr = {}
    # address objects
    i = 0
    while i < len(lines):
        if lines[i].strip() == "config firewall address":
            name = None
            while i < len(lines) and lines[i].strip() != "end":
                s = lines[i].strip()
                me = re.match(r'edit "?([^"]+)"?', s)
                if me:
                    name = me.group(1)
                ms = re.match(r'set subnet (\S+) (\S+)', s)
                if ms and name:
                    c = _mask_to_cidr(ms.group(1), ms.group(2))
                    if c:
                        addr[name] = c
                i += 1
        i += 1
    # policies
    rules, i = [], 0
    while i < len(lines):
        if lines[i].strip() == "config firewall policy":
            i += 1
            cur, start = {}, i
            while i < len(lines) and lines[i].strip() != "end":
                s = lines[i].strip()
                if s.startswith("edit "):
                    cur, start = {}, i
                elif s.startswith("set name"):
                    cur["name"] = s.split('"')[1] if '"' in s else s.split()[-1]
                elif s.startswith("set srcaddr"):
                    cur["src"] = re.findall(r'"([^"]+)"', s) or s.split()[2:]
                elif s.startswith("set dstaddr"):
                    cur["dst"] = re.findall(r'"([^"]+)"', s) or s.split()[2:]
                elif s.startswith("set service"):
                    cur["svc"] = (re.findall(r'"([^"]+)"', s) or s.split()[2:])
                elif s.startswith("set action"):
                    cur["action"] = s.split()[-1]
                elif s == "next":
                    act = "allow" if cur.get("action", "deny") == "accept" else "deny"
                    svc = ",".join(cur.get("svc", ["any"])) or "any"
                    for sa in (cur.get("src") or ["all"]):
                        for da in (cur.get("dst") or ["all"]):
                            rules.append({"name": cur.get("name", f"policy-{start+1}"), "action": act,
                                          "src": "any" if sa.lower() == "all" else addr.get(sa, sa),
                                          "dst": "any" if da.lower() == "all" else addr.get(da, da),
                                          "service": "any" if svc.upper() == "ALL" else svc,
                                          "vendor": "fortinet", "file": fname, "line": start + 1,
                                          "raw": f"policy {cur.get('name','')}"})
                    cur = {}
                i += 1
        i += 1
    return rules


def parse_juniper(text: str, fname: str = "juniper") -> list:
    """Juniper SRX: address-book + 'set security policies from-zone .. to-zone .. policy ..'."""
    addr = {}
    for m in re.finditer(r'address-book(?: global)?(?: address| address )(\S+) (\S+/\d+)', text):
        addr[m.group(1)] = m.group(2)
    for m in re.finditer(r'security-zone \S+ address-book address (\S+) (\S+/\d+)', text):
        addr[m.group(1)] = m.group(2)
    pols = {}
    for i, ln in enumerate(text.splitlines()):
        m = re.search(r'from-zone (\S+) to-zone (\S+) policy (\S+) (.*)', ln)
        if not m:
            continue
        key = (m.group(1), m.group(2), m.group(3))
        p = pols.setdefault(key, {"src": [], "dst": [], "action": "deny", "line": i + 1})
        rest = m.group(4)
        sm = re.search(r'match source-address (\S+)', rest)
        dm = re.search(r'match destination-address (\S+)', rest)
        if sm:
            p["src"].append(sm.group(1))
        if dm:
            p["dst"].append(dm.group(1))
        if "then permit" in rest:
            p["action"] = "allow"
        elif "then deny" in rest or "then reject" in rest:
            p["action"] = "deny"
    rules = []
    for (fz, tz, name), p in pols.items():
        for sa in (p["src"] or ["any"]):
            for da in (p["dst"] or ["any"]):
                rules.append({"name": name, "action": p["action"],
                              "src": "any" if sa.lower() in ("any", "all") else addr.get(sa, sa),
                              "dst": "any" if da.lower() in ("any", "all") else addr.get(da, da),
                              "service": "any", "vendor": "juniper", "file": fname,
                              "line": p["line"], "raw": f"from {fz} to {tz} policy {name}"})
    return rules


def parse_generic(obj, fname: str = "generic") -> list:
    """A list of normalized rule dicts, or a dict with 'rules'."""
    items = obj.get("rules", []) if isinstance(obj, dict) else (obj if isinstance(obj, list) else [])
    out = []
    for r in items:
        out.append({"name": r.get("name", "(rule)"), "action": r.get("action", "allow"),
                    "src": r.get("src", "any"), "dst": r.get("dst", "any"),
                    "service": r.get("service", "any"), "vendor": "generic", "file": fname, "raw": str(r)})
    return out


def _wild_to_cidr(ip, wild):
    try:
        inv = int(ipaddress.ip_address("255.255.255.255")) ^ int(ipaddress.ip_address(wild))
        return str(ipaddress.ip_network(f"{ip}/{ipaddress.ip_address(inv)}", strict=False))
    except ValueError:
        return None


def parse_cisco_ios(text: str, fname: str = "cisco-ios") -> list:
    """Cisco IOS: 'ip access-list extended NAME' with wildcard-mask permit/deny lines."""
    rules, acl = [], None

    def addr(toks, j):
        if toks[j] == "any":
            return "any", j + 1
        if toks[j] == "host":
            return f"{toks[j+1]}/32", j + 2
        return (_wild_to_cidr(toks[j], toks[j + 1]) or "any"), j + 2

    for i, ln in enumerate(text.splitlines()):
        s = ln.strip()
        m = re.match(r'ip access-list extended (\S+)', s)
        if m:
            acl = m.group(1); continue
        pm = re.match(r'(permit|deny) (\S+) (.*)', s)
        if not pm or acl is None:
            continue
        rest = pm.group(3).split()
        try:
            src, k = addr(rest, 0)
            dst, k = addr(rest, k)
            svc = pm.group(2)
            if k < len(rest) and rest[k] == "eq":
                svc = f"{pm.group(2)}/{rest[k+1]}"
        except IndexError:
            continue
        rules.append({"name": acl, "action": "allow" if pm.group(1) == "permit" else "deny",
                      "src": src, "dst": dst, "service": svc, "vendor": "cisco-ios",
                      "file": fname, "line": i + 1, "raw": s})
    return rules


def parse_checkpoint(payload, fname: str = "checkpoint") -> list:
    """Check Point (R80+) Management-API export: a JSON document with named
    address `objects` and an ordered `rulebase`. This is the realistic
    integration path — Check Point policy is not CLI text, it is pulled from the
    management server as structured objects. Accepts a JSON string or a parsed
    dict/list so it round-trips through the generic ingestion path too."""
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except (ValueError, TypeError):
            return []
    objs = {}
    for o in (payload.get("objects", []) if isinstance(payload, dict) else []):
        name = o.get("name")
        sub = o.get("subnet4") or o.get("subnet") or o.get("ipv4-address")
        ml, mask = o.get("mask-length4"), o.get("subnet-mask")
        if not (name and sub):
            continue
        if ml is not None:
            objs[name] = f"{sub}/{ml}"
        elif mask:
            objs[name] = _mask_to_cidr(sub, mask) or sub
        else:
            objs[name] = f"{sub}/32"

    def to_cidr(v):
        if v is None or str(v).lower() in ("any", "all", "*"):
            return "any"
        return objs.get(v, v)                 # object name -> CIDR, else assume literal

    rb = payload.get("rulebase", payload.get("rules", [])) if isinstance(payload, dict) else payload
    rules = []
    for idx, r in enumerate(rb or []):
        if not isinstance(r, dict):
            continue
        act = str(r.get("action", "Accept")).lower()
        action = "allow" if act in ("accept", "allow", "permit", "apply layer") else "deny"
        svc = r.get("service", r.get("services", ["Any"]))
        svc = ",".join(map(str, svc)) if isinstance(svc, list) else str(svc)
        srcs = r.get("source", r.get("sources", ["Any"]))
        dsts = r.get("destination", r.get("destinations", ["Any"]))
        srcs = srcs if isinstance(srcs, list) else [srcs]
        dsts = dsts if isinstance(dsts, list) else [dsts]
        for sa in srcs:
            for da in dsts:
                rules.append({"name": r.get("name", f"rule-{idx+1}"), "action": action,
                              "src": to_cidr(sa), "dst": to_cidr(da),
                              "service": "any" if svc.lower() in ("any", "") else svc,
                              "vendor": "checkpoint", "file": fname,
                              "line": r.get("line", idx + 1), "raw": f"cp rule {r.get('name','')}"})
    return rules


def _first_cidr(s: str) -> str:
    s = (s or "").strip()
    m = re.search(r'(\d+\.\d+\.\d+\.\d+/\d+)', s)             # CIDR
    if m:
        return m.group(1)
    m = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)', s)   # ip mask
    if m:
        return _mask_to_cidr(m.group(1), m.group(2)) or "any"
    m = re.search(r'(\d+\.\d+\.\d+\.\d+)', s)                 # bare host
    if m:
        return f"{m.group(1)}/32"
    if s.lower() in ("any", "any-ipv4", "", "none"):
        return "any"
    return s                                                 # object name fallthrough


def parse_firepower(text: str, fname: str = "firepower") -> list:
    """Cisco Firepower / FTD `show access-control-config`: access rules printed as
    blocks headed by `Rule: NAME`, with `Action:`, `Source Networks:` and
    `Destination Networks:` lines. Block / Allow / Trust map to allow|deny."""
    rules, cur = [], None

    def flush():
        if cur and cur.get("name"):
            act = cur.get("action", "allow").lower()
            rules.append({"name": cur["name"],
                          "action": "allow" if act in ("allow", "trust", "permit", "fastpath") else "deny",
                          "src": cur.get("src", "any"), "dst": cur.get("dst", "any"),
                          "service": cur.get("svc", "any"), "vendor": "firepower",
                          "file": fname, "line": cur.get("line", 0), "raw": f"rule {cur['name']}"})

    for i, ln in enumerate(text.splitlines()):
        s = ln.strip()
        m = re.search(r'\bRule:\s*(.+?)\s*\]?[-=\s]*$', s)
        if m and not s.lower().startswith(("total", "number")):
            flush()
            cur = {"name": m.group(1).strip().strip("[]=- "), "line": i + 1}
            continue
        if cur is None:
            continue
        am = re.match(r'Action\s*:\s*(\w+)', s, re.I)
        if am:
            cur["action"] = am.group(1)
        sm = re.match(r'Source Networks\s*:\s*(.+)', s, re.I)
        if sm:
            cur["src"] = _first_cidr(sm.group(1))
        dm = re.match(r'Destination Networks\s*:\s*(.+)', s, re.I)
        if dm:
            cur["dst"] = _first_cidr(dm.group(1))
        vm = re.match(r'(?:Destination Ports|Service|Applications?)\s*:\s*(.+)', s, re.I)
        if vm and cur.get("svc", "any") == "any":
            v = vm.group(1).strip()
            if v and v.lower() not in ("any", "any/any"):
                cur["svc"] = v
    flush()
    return rules


_PARSERS = {"paloalto": parse_paloalto, "pan-os": parse_paloalto,
            "cisco-asa": parse_cisco_asa, "asa": parse_cisco_asa, "cisco": parse_cisco_asa,
            "cisco-ios": parse_cisco_ios, "ios": parse_cisco_ios,
            "fortinet": parse_fortinet, "fortigate": parse_fortinet,
            "juniper": parse_juniper, "srx": parse_juniper, "junos": parse_juniper,
            "checkpoint": parse_checkpoint, "check-point": parse_checkpoint, "gaia": parse_checkpoint,
            "firepower": parse_firepower, "ftd": parse_firepower, "fmc": parse_firepower,
            "generic": parse_generic}
SUPPORTED = ["paloalto", "cisco-asa", "cisco-ios", "fortinet", "juniper",
             "checkpoint", "firepower", "generic"]


def parse(vendor: str, payload, fname: str = "") -> list:
    fn = _PARSERS.get((vendor or "").strip().lower())
    if not fn:
        raise ValueError(f"unknown firewall vendor '{vendor}'; supported: {SUPPORTED}")
    return fn(payload, fname or vendor)


# --------------------------------------------------------------------------- zone resolution
def zones_for(spec, subnets: list) -> set:
    """Resolve an address spec ('any' | CIDR | IP) to the set of zones it touches."""
    if not spec or spec == "any":
        return {s["zone"] for s in subnets}
    try:
        net = ipaddress.ip_network(spec, strict=False)
    except ValueError:
        return set()
    out = set()
    for s in subnets:
        try:
            if net.overlaps(ipaddress.ip_network(s["cidr"], strict=False)):
                out.add(s["zone"])
        except ValueError:
            continue
    return out


def _zone_of_ip(ip, subnets):
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return None
    for s in subnets:
        try:
            if addr in ipaddress.ip_network(s["cidr"], strict=False):
                return s["zone"]
        except ValueError:
            continue
    return None


def _observed(result: dict, subnets: list) -> dict:
    """Cross-zone pairs actually seen in the analysis, with one evidence example."""
    pairs = {}
    for e in (result or {}).get("events", []):
        f = e.get("f", {}) or {}
        src = f.get("src") or f.get("src_ip") or (e.get("srcAsset") or {}).get("ip")
        dst = f.get("dst") or f.get("asset") or (e.get("dstAsset") or {}).get("ip")
        za, zb = _zone_of_ip(src, subnets), _zone_of_ip(dst, subnets)
        if za and zb and za != zb:
            pairs.setdefault((za, zb), {"src": src, "dst": dst, "summary": e.get("summary", "")})
    return pairs


# --------------------------------------------------------------------------- reconciliation
def _levels(pol):
    return pol.get("purdue_levels", {}) or {}


def _crosses_down(a, b, pol):
    lv = _levels(pol)
    return a in lv and b in lv and lv[a] > lv[b]


def _fin(cat, sev, a, b, detail, rules=None, evidence=None):
    f = {"category": cat, "severity": sev, "from": a, "to": b, "detail": detail}
    if rules:
        f["rules"] = [{"name": r["name"], "file": r["file"], "line": r.get("line"),
                       "vendor": r["vendor"], "service": r.get("service")} for r in rules[:4]]
    if evidence:
        f["evidence"] = evidence
    return f


_STD = {
    "observed_not_intended": ["IEC 62443 SR 5.1", "NERC CIP-005 R1"],
    "observed_not_permitted": ["IEC 62443 SR 5.1"],
    "permitted_not_intended": ["IEC 62443 SR 5.1", "NERC CIP-005 R1"],
    "inbound_to_isolated": ["IEC 62443 SR 5.2", "IEC 62443 SR 3.1"],
    "broad_rule": ["IEC 62443 SR 5.2", "NERC CIP-005 R1"],
    "intended_not_permitted": ["IEC 62443 SR 5.1"],
    "permitted_unused": ["IEC 62443 SR 5.2"],
    "shadowed_rule": ["IEC 62443 SR 5.2"],
}

# finding -> OT-safe remediation. Segmentation fixes are BOUNDARY actions at the
# IT/OT conduit — never a controller write — so they honour the same safety
# invariants as every RAT Flea Cortex response (tiered, human-gated near the process).
_REMEDY = {
    "observed_not_intended":  ("Block {a} → {b} at the IT/OT conduit firewall and remove/tighten the permitting rule", 2),
    "inbound_to_isolated":    ("Remove the inbound permit to {b}; enforce a one-way/diode path to the safety zone", 2),
    "permitted_not_intended": ("Scope or remove the rule that permits {a} → {b} to match the approved design", 2),
    "observed_not_permitted": ("Investigate the shadow path {a} → {b}; add an explicit rule or block it at the conduit", 1),
    "broad_rule":             ("Replace the overly broad any/any rule with least-privilege rules", 2),
    "intended_not_permitted": ("Implement the approved conduit {a} → {b} with a scoped rule", 0),
    "permitted_unused":       ("Remove the dead rule (permitted but never used — unnecessary attack surface)", 0),
    "shadowed_rule":          ("Remove the shadowed/redundant rule", 0),
}
_APPROVAL = {0: "Autonomous (config ticket)", 1: "Autonomous + 1 analyst",
             2: "SOC + network owner approval", 3: "Recommend-only"}


def remediate(report: dict) -> list:
    saf = getattr(nerve_config, "SAFETY", {}) or {}
    max_auto = int(saf.get("max_autonomous_tier", 1))
    out = []
    for f in report.get("findings", []):
        tmpl, tier = _REMEDY.get(f["category"], ("Review and remediate", 1))
        rules = f.get("rules") or [{}]
        rule = rules[0]
        action = tmpl.format(a=f.get("from") or "", b=f.get("to") or "")
        item = {"category": f["category"], "severity": f["severity"],
                "from": f.get("from"), "to": f.get("to"),
                "action": action, "tier": tier, "approval": _APPROVAL.get(tier, "Review"),
                "auto": tier <= max_auto, "touches_process": False,
                "rule": rule.get("name"), "file": rule.get("file"), "line": rule.get("line"),
                "note": "Boundary action at the IT/OT conduit — no controller write; honours the controller-write ban."}
        # Shadowed-rule auto-cleanup: name the exact covering rule, make it a
        # one-click safe removal (no traffic depends on a fully-shadowed rule).
        if f["category"] == "shadowed_rule" and len(rules) >= 2 and rules[1].get("name"):
            cov = rules[1]
            item["action"] = (f"Remove shadowed rule '{rule.get('name')}' "
                              f"({rule.get('file')}:{rule.get('line')}) — fully covered by "
                              f"'{cov.get('name')}' ({cov.get('file')}:{cov.get('line')}); "
                              f"no traffic depends on it")
            item["covered_by"] = {"name": cov.get("name"), "file": cov.get("file"), "line": cov.get("line")}
            item["cleanup"] = True
        elif f["category"] == "permitted_unused":
            item["cleanup"] = True        # dead rule — safe to retire
        out.append(item)
    return out


def cleanup_suggestions(report: dict) -> list:
    """The subset of remediations that are safe, tier-0 config *removals*
    (shadowed/redundant and dead rules) — auto-cleanup a network owner can
    apply as a single hygiene change. Each names the rule and (for shadows)
    the covering rule, with file:line traceability."""
    return [r for r in report.get("remediations", []) if r.get("cleanup")]


# --------------------------------------------------------------------------- drift
_BASELINE = {"posture": None, "at": None}


def _posture(report):
    return {
        "violations": {(f.get("from"), f.get("to"), f["category"]) for f in report.get("findings", [])},
        "permitted": {(c["from"], c["to"]) for c in report.get("matrix", []) if c.get("permitted")},
    }


def set_baseline(report) -> dict:
    _BASELINE["posture"] = _posture(report)
    _BASELINE["at"] = datetime.now(timezone.utc).isoformat()
    return {"baseline_set": True, "at": _BASELINE["at"]}


def drift(report) -> dict:
    cur = _posture(report)
    if not _BASELINE["posture"]:
        set_baseline(report)
        return {"baseline": True, "at": _BASELINE["at"], "new_violations": [], "resolved": [],
                "new_permitted": [], "removed_permitted": []}
    b = _BASELINE["posture"]
    def _pairs(s):
        return [{"from": x[0], "to": x[1], "category": x[2]} for x in s]
    return {
        "baseline": False, "baseline_at": _BASELINE["at"],
        "new_violations": _pairs(cur["violations"] - b["violations"]),
        "resolved": _pairs(b["violations"] - cur["violations"]),
        "new_permitted": [{"from": a, "to": c} for (a, c) in (cur["permitted"] - b["permitted"])],
        "removed_permitted": [{"from": a, "to": c} for (a, c) in (b["permitted"] - cur["permitted"])],
    }


def assess(result: dict, configs: list) -> dict:
    """configs: list of {vendor, name, text|payload}. Returns the assurance report."""
    pol = _policy()
    subnets = pol.get("subnets", []) or []
    intended = {(c["from"], c["to"]) for c in pol.get("intended_conduits", [])}
    isolated = set(pol.get("isolated_zones", []))
    weights = pol.get("weights", {})

    rules = []
    for c in configs:
        rules += parse(c["vendor"], c.get("text", c.get("payload")), c.get("name", ""))
    allow = [r for r in rules if r["action"] == "allow"]

    permitted = {}
    broad = []
    for r in allow:
        fully_broad = r["src"] == "any" and r["dst"] == "any"
        if fully_broad or r["src"] == "any" or r["dst"] == "any" or r["service"] in ("any", None, ""):
            broad.append(r)
        if fully_broad:
            continue                      # don't explode any/any into every pair
        for a in zones_for(r["src"], subnets):
            for b in zones_for(r["dst"], subnets):
                if a != b:
                    permitted.setdefault((a, b), []).append(r)

    observed = _observed(result, subnets)
    findings = []

    for (a, b), rs in permitted.items():
        if b in isolated:
            findings.append(_fin("inbound_to_isolated", "Critical", a, b,
                                 f"config permits {a} → {b}, an isolated/safety zone that must take no inbound conduit", rs))
        elif (a, b) not in intended:
            sev = "High" if _crosses_down(a, b, pol) else "Medium"
            findings.append(_fin("permitted_not_intended", sev, a, b,
                                 f"config permits {a} → {b}, a path the segmentation design never approved", rs))

    for (a, b), ev in observed.items():
        also = (a, b) in permitted
        if (a, b) not in intended:
            d = f"traffic observed {a} → {b}, which the design forbids"
            d += " — and the firewall config permits it (the exact path let through)" if also else ""
            findings.append(_fin("observed_not_intended", "Critical", a, b, d, evidence=ev))
        elif not also:
            findings.append(_fin("observed_not_permitted", "High", a, b,
                                 f"traffic observed {a} → {b} with no firewall rule that permits it (drift / shadow path)", evidence=ev))

    for (a, b) in intended:
        if (a, b) not in permitted:
            findings.append(_fin("intended_not_permitted", "Medium", a, b,
                                 "the design approves this conduit but no config rule implements it (operational gap)"))

    for (a, b) in permitted:
        if (a, b) in intended and (a, b) not in observed:
            findings.append(_fin("permitted_unused", "Low", a, b,
                                 "permitted and approved but never observed — candidate dead rule / unnecessary attack surface",
                                 permitted[(a, b)]))

    for r in broad:
        sev = "High" if r["src"] == "any" and r["dst"] == "any" else "Medium"
        findings.append(_fin("broad_rule", sev, None, None,
                             f"overly broad rule '{r['name']}' ({r['src']} → {r['dst']} / {r['service']})", [r]))

    # rule hygiene: a rule shadowed by an EARLIER broader allow ON THE SAME DEVICE
    # (shadowing is an ordered, per-policy property — a rule on another box can't
    # shadow this one).
    for idx, r in enumerate(allow):
        rs, rd = zones_for(r["src"], subnets), zones_for(r["dst"], subnets)
        if not rs or not rd:
            continue
        for pr in allow[:idx]:
            if pr["file"] != r["file"]:
                continue
            ps, pd = zones_for(pr["src"], subnets), zones_for(pr["dst"], subnets)
            svc_cov = pr["service"] in ("any", None, "", "ip") or pr["service"] == r["service"]
            if rs <= ps and rd <= pd and svc_cov and pr is not r:
                findings.append(_fin("shadowed_rule", "Low", None, None,
                                     f"rule '{r['name']}' ({r['file']}:{r.get('line')}) is shadowed by earlier broader rule '{pr['name']}'",
                                     [r, pr]))
                break

    for f in findings:
        f["standards"] = _STD.get(f["category"], [])
    sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    findings.sort(key=lambda f: sev_rank.get(f["severity"], 9))

    penalty = sum(weights.get(f["category"], 5) for f in findings)
    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    counts = {}
    for f in findings:
        counts[f["category"]] = counts.get(f["category"], 0) + 1

    rep = {
        "product": "RAT Flea Cortex — Segmentation Assurance",
        "zones": [s["zone"] for s in subnets],
        "planes": {"intended": len(intended), "permitted": len(permitted),
                   "observed": len(observed), "rules_parsed": len(rules)},
        "score": score, "grade": grade,
        "findings": findings, "counts": counts,
        "matrix": _matrix(subnets, intended, permitted, observed, pol),
    }
    rep["remediations"] = remediate(rep)       # OT-safe, tiered fixes (loop closer)
    rep["cleanup"] = cleanup_suggestions(rep)   # safe one-click rule-hygiene removals
    rep["timeline"] = timeline_events(rep)      # active violations as incident-timeline events
    return rep


# --------------------------------------------------------------------------- incident timeline
_TL_TITLE = {
    "observed_not_intended": "Segmentation breach — traffic {a} → {b} crossed a boundary the design forbids",
    "observed_not_permitted": "Segmentation drift — unexplained traffic {a} → {b} (no permitting rule)",
    "inbound_to_isolated": "Isolated-zone exposure — {b} accepts an inbound conduit from {a}",
}
# only *active* categories reach the live incident timeline — the ones a SOC
# must triage now, not latent config-hygiene items.
_TL_ACTIVE = ("observed_not_intended", "observed_not_permitted", "inbound_to_isolated")
_SEV = {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low"}


def timeline_events(report: dict) -> list:
    """Turn active segmentation violations into incident-timeline event dicts so
    segmentation findings flow into the same live SOC timeline as every other
    RAT Flea Cortex detection — not a separate silo. Shape matches the console alert/event
    schema (id, at, engine, severity, technique, summary)."""
    now = datetime.now(timezone.utc).isoformat()
    evs = []
    for f in report.get("findings", []):
        if f["category"] not in _TL_ACTIVE:
            continue
        a, b = f.get("from") or "?", f.get("to") or "?"
        title = _TL_TITLE[f["category"]].format(a=a, b=b)
        evs.append({
            "id": f"SEG-{abs(hash((a, b, f['category']))) % 100000:05d}",
            "at": now, "ts": now, "engine": "Segmentation Assurance", "source": "SEG",
            "severity": _SEV.get(f["severity"], "medium"),
            "from": a, "to": b, "zone_from": a, "zone_to": b,
            "title": title, "summary": title, "detail": f.get("detail", ""),
            "category": f["category"], "technique": "T0886", "tactic": "Lateral Movement",
            "kill_chain": "Pivot / lateral movement", "standards": f.get("standards", []),
            "evidence": f.get("evidence"), "rules": f.get("rules"), "feeds": "incident-timeline",
        })
    return evs


def _matrix(subnets, intended, permitted, observed, pol):
    zones = []
    seen = set()
    for s in subnets:
        if s["zone"] not in seen:
            seen.add(s["zone"]); zones.append(s["zone"])
    cells = []
    for a in zones:
        for b in zones:
            if a == b:
                continue
            i, p, o = (a, b) in intended, (a, b) in permitted, (a, b) in observed
            if not (i or p or o):
                continue
            cells.append({"from": a, "to": b, "intended": i, "permitted": p, "observed": o})
    return cells


# --------------------------------------------------------------------------- path analysis
def _resolve_zone(target: str, subnets: list):
    """A zone name, an IP, or an asset name -> a zone."""
    if not target:
        return None
    for s in subnets:
        if s["zone"].lower() == target.lower():
            return s["zone"]
    z = _zone_of_ip(target, subnets)
    if z:
        return z
    for a in getattr(data, "ASSETS", []):          # asset name/ip -> zone via its subnet
        if target.lower() in (a.get("name", "").lower(), a.get("ip", "")):
            return _zone_of_ip(a.get("ip"), subnets)
    return None


def path_analysis(configs: list, result: dict, src: str, dst: str) -> dict:
    """Trace the permitted path from src to dst back to the exact rule(s) and file+line.
    This is the config-only question — but answered inside the three-plane model, so the
    result also says whether the path is approved (intent) and in use (observed)."""
    pol = _policy()
    subnets = pol.get("subnets", []) or []
    intended = {(c["from"], c["to"]) for c in pol.get("intended_conduits", [])}
    za, zb = _resolve_zone(src, subnets), _resolve_zone(dst, subnets)
    rules = []
    for c in configs:
        rules += parse(c["vendor"], c.get("text", c.get("payload")), c.get("name", ""))
    hits = []
    for r in rules:
        if r["action"] != "allow":
            continue
        if za in zones_for(r["src"], subnets) and zb in zones_for(r["dst"], subnets):
            hits.append({"name": r["name"], "file": r["file"], "line": r.get("line"),
                         "vendor": r["vendor"], "service": r.get("service"), "raw": r.get("raw")})
    observed = (za, zb) in _observed(result, subnets)
    permitted = bool(hits)
    approved = (za, zb) in intended
    if permitted and not approved:
        verdict = "latent_exposure" if not observed else "active_violation_permitted"
    elif observed and not permitted:
        verdict = "shadow_path"
    elif not permitted and approved:
        verdict = "operational_gap"
    elif permitted and approved:
        verdict = "in_policy"
    else:
        verdict = "blocked"
    return {"src": src, "dst": dst, "src_zone": za, "dst_zone": zb,
            "permitted": permitted, "approved": approved, "observed": observed,
            "verdict": verdict, "permitting_rules": hits}


# --------------------------------------------------------------------------- scheduled collection
import threading
from datetime import datetime, timezone

COLLECT_STATS = {"running": False, "cycles": 0, "last": None, "devices": {}}
CURRENT_CONFIGS: list = []
_c_thread = None
_c_stop = threading.Event()


def _collection_sources() -> list:
    """Device config sources. Air-gapped-safe: file paths (a staged drop dir / git export).
    A per-deployment fetcher can replace this to pull over SSH/API/SCP."""
    pol = _policy()
    srcs = (pol.get("collection", {}) or {}).get("sources", [])
    return srcs or []


def collect_once() -> dict:
    """One collection cycle: read each configured device's current config and re-stage it.
    Returns the collected config set (also stored in CURRENT_CONFIGS)."""
    import os
    now = datetime.now(timezone.utc).isoformat()
    cfgs = []
    for s in _collection_sources():
        path = s.get("path")
        if path and os.path.exists(path):
            try:
                cfgs.append({"vendor": s["vendor"], "name": s.get("name", os.path.basename(path)),
                             "text": open(path, encoding="utf-8").read()})
                COLLECT_STATS["devices"][s.get("name", path)] = {"vendor": s["vendor"], "collected": now, "ok": True}
            except Exception:
                COLLECT_STATS["devices"][s.get("name", path)] = {"vendor": s["vendor"], "collected": now, "ok": False}
    if not cfgs:
        cfgs = sample_configs()           # fall back to shipped samples
    CURRENT_CONFIGS[:] = cfgs
    COLLECT_STATS.update(cycles=COLLECT_STATS["cycles"] + 1, last=now)
    return {"collected": len(cfgs), "at": now, "devices": list(COLLECT_STATS["devices"])}


def current_configs() -> list:
    return CURRENT_CONFIGS or sample_configs()


def _c_loop(interval: float):
    collect_once()
    while not _c_stop.wait(interval):
        collect_once()


def start_collection(interval: float = 3600.0):
    global _c_thread
    if COLLECT_STATS["running"]:
        return
    _c_stop.clear()
    _c_thread = threading.Thread(target=_c_loop, args=(interval,), daemon=True)
    _c_thread.start()
    COLLECT_STATS["running"] = True


def stop_collection():
    _c_stop.set()
    COLLECT_STATS["running"] = False


# --------------------------------------------------------------------------- sample configs
import os


def _sample_dir():
    here = os.path.dirname(__file__)
    for cand in (os.environ.get("NERVE_CONFIG_DIR"),
                 os.path.join(here, "..", "..", "config")):
        if cand and os.path.isdir(os.path.join(cand, "segmentation", "samples")):
            return os.path.join(cand, "segmentation", "samples")
    return None


def sample_configs() -> list:
    d = _sample_dir()
    out = []
    if d:
        for vendor, fn in (("paloalto", "paloalto.conf"), ("cisco-asa", "cisco-asa.conf"),
                           ("cisco-ios", "cisco-ios.conf"), ("fortinet", "fortinet.conf"),
                           ("juniper", "juniper.conf"), ("checkpoint", "checkpoint.json"),
                           ("firepower", "firepower.txt")):
            p = os.path.join(d, fn)
            if os.path.exists(p):
                out.append({"vendor": vendor, "name": fn, "text": open(p, encoding="utf-8").read()})
    return out
