# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Threat-intel feed loaders: STIX 2.x bundles, TAXII 2.1 collections, and MISP
events -> RAT Flea Cortex indicators, merged into the intel engine at runtime by the
scheduler.

Air-gapped-safe by design: a loader takes `content` (a STIX/MISP export the
customer pushes in) or a local `path`; it will also pull a `url` when the
deployment allows outbound and a fetcher is provided. Nothing is required to
reach the internet for the loaders to work.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

# STIX pattern extractors: [ipv4-addr:value = '1.2.3.4'], domain-name:value, file:hashes.'SHA-256', url:value
_STIX_PATTERNS = {
    "ip": re.compile(r"ipv4-addr:value\s*=\s*'([^']+)'"),
    "ip6": re.compile(r"ipv6-addr:value\s*=\s*'([^']+)'"),
    "domain": re.compile(r"domain-name:value\s*=\s*'([^']+)'"),
    "url": re.compile(r"url:value\s*=\s*'([^']+)'"),
    "hash": re.compile(r"file:hashes\.[^=]*=\s*'([^']+)'"),
}
# MISP attribute type -> RAT Flea Cortex indicator type
_MISP_TYPE = {
    "ip-dst": "ip", "ip-src": "ip", "ip-dst|port": "ip", "ip-src|port": "ip",
    "domain": "domain", "hostname": "domain", "domain|ip": "domain",
    "url": "url", "uri": "url",
    "md5": "hash", "sha1": "hash", "sha256": "hash", "filename|sha256": "hash",
    "vulnerability": "cve",
}


def _ind(typ, value, context="", actor="", confidence="medium", source=""):
    return {"type": typ, "value": value, "context": context, "actor": actor,
            "confidence": confidence, "source": source}


def _conf_from_score(score):
    try:
        s = int(score)
    except (TypeError, ValueError):
        return "medium"
    return "high" if s >= 75 else ("low" if s <= 25 else "medium")


def parse_stix(content) -> list:
    """Parse a STIX 2.x bundle (dict or JSON string) into RAT Flea Cortex indicators."""
    if isinstance(content, (str, bytes)):
        try:
            content = json.loads(content)
        except (ValueError, TypeError):
            return []
    objs = content.get("objects", content if isinstance(content, list) else []) or []
    out = []
    for o in objs:
        if not isinstance(o, dict) or o.get("type") != "indicator":
            continue
        pattern = o.get("pattern", "") or ""
        ctx = o.get("name") or o.get("description") or ""
        conf = _conf_from_score(o.get("confidence"))
        for typ, rx in _STIX_PATTERNS.items():
            for m in rx.findall(pattern):
                out.append(_ind("ip" if typ == "ip6" else typ, m,
                                context=ctx[:160], confidence=conf, source="stix"))
        # CVEs sometimes arrive as external_references on vulnerability objects
    for o in objs:
        if isinstance(o, dict) and o.get("type") == "vulnerability":
            for ref in o.get("external_references", []):
                if ref.get("source_name") == "cve" and ref.get("external_id"):
                    out.append(_ind("cve", ref["external_id"], context=o.get("name", ""), source="stix"))
    return out


def parse_taxii(envelope) -> list:
    """TAXII 2.1 collection response -> indicators (the envelope wraps STIX objects)."""
    if isinstance(envelope, (str, bytes)):
        try:
            envelope = json.loads(envelope)
        except (ValueError, TypeError):
            return []
    return parse_stix({"objects": envelope.get("objects", [])})


def parse_misp(content) -> list:
    """Parse a MISP event/export (dict or JSON string) into RAT Flea Cortex indicators."""
    if isinstance(content, (str, bytes)):
        try:
            content = json.loads(content)
        except (ValueError, TypeError):
            return []
    # accept {"response":[{"Event":{...}}]}, {"Event":{...}}, or a bare attribute list
    events = []
    if isinstance(content, dict) and "response" in content:
        events = [e.get("Event", e) for e in content["response"]]
    elif isinstance(content, dict) and "Event" in content:
        events = [content["Event"]]
    elif isinstance(content, dict) and "Attribute" in content:
        events = [content]
    elif isinstance(content, list):
        events = [{"Attribute": content}]
    out = []
    for ev in events:
        actor = ""
        for tag in (ev.get("Tag", []) or []):
            tn = tag.get("name", "")
            if "threat-actor" in tn or "intrusion-set" in tn:
                actor = tn.split("=")[-1].strip('"')
        attrs = list(ev.get("Attribute", []) or [])
        for obj in (ev.get("Object", []) or []):
            attrs.extend(obj.get("Attribute", []) or [])
        for a in attrs:
            typ = _MISP_TYPE.get(a.get("type"))
            if not typ:
                continue
            val = str(a.get("value", "")).split("|")[0]
            if not val:
                continue
            out.append(_ind(typ, val, context=a.get("comment", "") or ev.get("info", ""),
                            actor=actor, confidence="high" if a.get("to_ids") else "medium", source="misp"))
    return out


_LOADERS = {"stix": parse_stix, "taxii": parse_taxii, "misp": parse_misp}
SUPPORTED = ["stix", "taxii", "misp"]


def load(feed_type: str, content) -> list:
    """Parse `content` for the given feed type into indicators (deduped by type+value)."""
    fn = _LOADERS.get((feed_type or "").lower())
    if not fn:
        return []
    seen, out = set(), []
    for ind in fn(content):
        key = (ind["type"], ind["value"])
        if key in seen:
            continue
        seen.add(key)
        out.append(ind)
    return out


def fetch(url: str, timeout: float = 15.0):
    """Best-effort HTTP(S) fetch for deployments with outbound access. Returns text
    or None (air-gapped deployments push content in instead)."""
    try:
        import urllib.request
        with urllib.request.urlopen(url, timeout=timeout) as r:  # noqa: S310
            return r.read().decode("utf-8", "replace")
    except Exception:
        return None


def load_feed(feed: dict, content=None) -> dict:
    """Load one configured feed. Uses pushed `content` if given, else tries the feed's
    url when it is a real URL (not an env placeholder). Returns a result summary."""
    ftype = (feed.get("type") or "").lower()
    if ftype not in _LOADERS:
        return {"name": feed.get("name"), "type": ftype, "loaded": 0, "status": "unsupported"}
    raw, status = content, "pushed"
    if raw is None:
        url = feed.get("url", "")
        if isinstance(url, str) and url.startswith(("http://", "https://")):
            raw, status = fetch(url), "fetched"
        else:
            status = "awaiting_push"          # env: placeholder / air-gapped
    if not raw:
        return {"name": feed.get("name"), "type": ftype, "loaded": 0, "status": status,
                "at": datetime.now(timezone.utc).isoformat()}
    inds = load(ftype, raw)
    return {"name": feed.get("name"), "type": ftype, "loaded": len(inds), "indicators": inds,
            "status": "loaded", "at": datetime.now(timezone.utc).isoformat()}
