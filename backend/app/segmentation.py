"""NERVE Cortex(TM) - PROPRIETARY. Proprietary and unpublished work; patent
application in preparation.

Segmentation Assurance — NERVE's own concept, not a config-only validator.

A configuration-only tool answers one question: *what do my firewall rules
permit?* That is a single plane of truth. NERVE triangulates THREE and
reconciles them:

  INTENT    — the zone-to-zone flows the design actually approves (policy.yaml)
  PERMITTED — what the device configs (firewall/router/switch) really allow
  OBSERVED  — what traffic has actually crossed, from the live NERVE engine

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
or *in use*. NERVE can, because it already owns the observed plane.
"""
from __future__ import annotations

import ipaddress
import re

from . import data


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
    for ln in text.splitlines():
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
                      "src": src, "dst": dst, "service": svc, "vendor": "paloalto", "file": fname, "raw": ln.strip()})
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
    for ln in text.splitlines():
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
                      "src": src, "dst": dst, "service": svc, "vendor": "cisco-asa", "file": fname, "raw": s})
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


_PARSERS = {"paloalto": parse_paloalto, "pan-os": parse_paloalto,
            "cisco-asa": parse_cisco_asa, "asa": parse_cisco_asa, "cisco": parse_cisco_asa,
            "generic": parse_generic}
SUPPORTED = ["paloalto", "cisco-asa", "generic"]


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
        f["rules"] = [{"name": r["name"], "file": r["file"], "vendor": r["vendor"]} for r in rules[:4]]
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

    return {
        "product": "NERVE Cortex — Segmentation Assurance",
        "zones": [s["zone"] for s in subnets],
        "planes": {"intended": len(intended), "permitted": len(permitted),
                   "observed": len(observed), "rules_parsed": len(rules)},
        "score": score, "grade": grade,
        "findings": findings, "counts": counts,
        "matrix": _matrix(subnets, intended, permitted, observed, pol),
    }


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
        for vendor, fn in (("paloalto", "paloalto.conf"), ("cisco-asa", "cisco-asa.conf")):
            p = os.path.join(d, fn)
            if os.path.exists(p):
                out.append({"vendor": vendor, "name": fn, "text": open(p, encoding="utf-8").read()})
    return out
