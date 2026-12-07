# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex detection engine.

Pipeline: parse -> detect (8 engines, see schema.ENGINES; rules loaded from
config/engine/rules.yaml — currently 261) -> correlate (entity graph)
-> score (criticality + exposure) -> kill chain + attack path.

The engine/rule counts are derived from the live library (len(schema.ENGINES),
len(data.RULES)); see /api/overview and nervectl for the authoritative figures.
Rule COUNT is not detection EFFICACY — true/false-positive rates, latency and
ATT&CK-for-ICS coverage are measured by the validation harness in
backend/validation/ (docs/DETECTION_VALIDATION.md), not asserted here.

Pure Python, no external deps, so it is easy to read, test and port.
"""
from __future__ import annotations
import re
from datetime import datetime, timezone
from . import data
from . import physics

H = 3600  # seconds

_KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')
_LINE = re.compile(r'^(\d{4}-\d\d-\d\dT[\d:]+Z)\s+(\w+)\s+(.*)$')
# BSD syslog: <pri>Mon DD HH:MM:SS HOST key=value...  (real OT device/relay syslog)
_SYSLOG = re.compile(r'^<\d+>(\w{3})\s+(\d+)\s+([\d:]+)\s+(\S+)\s+(.*)$')
_MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
           "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}
_IP = re.compile(r'^\d+\.\d+\.\d+\.\d+$')


def _asset_by(key, val):
    for a in data.ASSETS:
        if a.get(key) == val:
            return a
    return None


def asset_of(v):
    if not v:
        return None
    return _asset_by("name", v) or _asset_by("ip", v)


def _kv(rest: str) -> dict:
    out = {}
    for m in _KV.finditer(rest):
        out[m.group(1)] = m.group(3) if m.group(3) is not None else m.group(2)
    return out


# --------------------------------------------------------------------------- field normalization
def _apply_field_map(f: dict) -> dict:
    """Map real decoder/syslog field names + values onto the canonical schema
    (config/engine/field_map.yaml). Wiring a parser is adding its names there."""
    fm = getattr(data, "FIELD_MAP", {}) or {}
    if not fm:
        return f
    for canon, aliases in (fm.get("aliases", {}) or {}).items():
        if canon in f:
            continue
        for a in aliases:
            if a in f:
                f[canon] = f[a]
                break
    # protocol string -> canonical key
    pv = fm.get("proto_values", {}) or {}
    if f.get("proto") is not None:
        pl = str(f["proto"]).strip().lower()
        for canon, names in pv.items():
            if pl == canon or pl in [str(n).lower() for n in names]:
                f["proto"] = canon
                break
    # MELSEC/FINS put the register in `device`
    if f.get("proto") in (fm.get("device_is_object_for", []) or []) and "device" in f and "object" not in f:
        f["object"] = f.pop("device")
    # function value -> canonical token (lower, spaces/hyphens -> underscore, strip leading zeros)
    if f.get("func") is not None:
        fv = re.sub(r"[\s-]+", "_", str(f["func"]).strip().lower())
        if fv.isdigit():
            fv = str(int(fv))
        f["func"] = fv
    # vendor event syslogs: derive a function token from the event keyword
    ef = fm.get("event_func", {}) or {}
    if "func" not in f and str(f.get("event", "")) in ef:
        f["func"] = ef[str(f["event"])]
    return f


def _derive_source(f: dict) -> str:
    fm = getattr(data, "FIELD_MAP", {}) or {}
    for rule in (fm.get("source_rules", []) or []):
        if "has_field" in rule and rule["has_field"] in f:
            return rule["source"]
        if "event_contains" in rule and rule["event_contains"] in str(f.get("event", "")):
            return rule["source"]
    return "ICS"


def _extract(raw: str):
    """Return (ts_iso, source, fields) for a line in either RAT Flea Cortex's native format
    (`<iso> SOURCE k=v`) or real BSD syslog (`<pri>Mon DD HH:MM:SS HOST k=v`)."""
    m = _LINE.match(raw)
    if m:
        f = _apply_field_map(_kv(m.group(3)))
        return m.group(1), m.group(2), f
    sm = _SYSLOG.match(raw)
    if sm:
        mon, day, clock, host, rest = sm.groups()
        try:
            dt = datetime(2026, _MONTHS.get(mon, 1), int(day),
                          *[int(x) for x in clock.split(":")], tzinfo=timezone.utc)
        except (ValueError, KeyError):
            return None
        f = _apply_field_map(_kv(rest))
        f.setdefault("host", host)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), _derive_source(f), f
    return None


def parse(text: str):
    events, bad = [], []
    for i, raw in enumerate(l.strip() for l in text.splitlines()):
        if not raw:
            continue
        ext = _extract(raw)
        if not ext:
            bad.append(raw)
            continue
        ts, src, f = ext
        try:
            t = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            bad.append(raw)
            continue
        e = {
            "id": f"E{i+1}", "ts": ts, "t": t, "source": src, "raw": raw, "f": f,
            "domain": "ot" if src in ("ICS", "HIST", "WIFI", "MQTT", "IOT") else "it",
        }
        e["srcAsset"] = asset_of(f.get("src")) or asset_of(f.get("src_ip")) or asset_of(f.get("by")) or asset_of(f.get("sensor")) or asset_of(f.get("host"))
        e["dstAsset"] = asset_of(f.get("dst")) or asset_of(f.get("asset")) or asset_of(f.get("target")) or (asset_of(f.get("host")) if src in ("WIN", "EDR", "AUTH") else None)
        e["host"] = f.get("host") or (e["srcAsset"]["name"] if e["srcAsset"] else f.get("src"))
        e["user"] = f.get("user")
        e["summary"] = _summarise(src, f)
        _enrich(e)                        # fcode/fclass + asset vendor/role (config-driven)
        events.append(e)
    events.sort(key=lambda x: x["t"])
    return events, bad


def _summarise(s, f):
    if s == "WIN":
        return {"4624": "Logon success", "4625": "Logon failure",
                "7045": "Service installed: " + f.get("service", ""), "1102": "Security log cleared"}.get(f.get("EventID"), "Windows " + f.get("EventID", ""))
    if s == "EDR":
        return "EDR: " + f.get("alert", "") + ((" (" + f["detail"] + ")") if f.get("detail") else "")
    if s == "FW":
        return f"Firewall {f.get('action')} {f.get('src')} -> {f.get('dst')}:{f.get('dport')}"
    if s == "RA":
        return f"Remote access {f.get('action')} {f.get('user')} -> {f.get('target')}"
    if s == "AUTH":
        return f"Auth {f.get('result')} {f.get('user')}" + ((" (" + f["note"] + ")") if f.get("note") else "")
    if s == "ICS":
        return f"{f.get('proto')} {f.get('func')}" + ((" reg " + f["register"]) if f.get("register") else "") + ((" x" + f["count"]) if f.get("count") else "")
    if s == "HIST":
        return f"{f.get('tag')} alarm {f.get('old')}->{f.get('new')}" if f.get("action") == "widened" else f"{f.get('tag')} {f.get('old')}->{f.get('new')} {f.get('unit','')}"
    if s == "WIFI":
        return f"{f.get('type')} x{f.get('count')} at {f.get('sensor')}"
    if s == "MQTT":
        return f"MQTT {f.get('topic','')} -> {f.get('dst')}" + ((" (" + f["broker"] + ")") if f.get("broker") else "")
    if s == "IOT":
        return "IoT: " + f.get("alert", "")
    return s


def _in_maint(t):
    d = datetime.fromtimestamp(t, tz=timezone.utc)
    return d.weekday() == data.MAINT["day"] and data.MAINT["from"] <= d.hour < data.MAINT["to"]


def _is_write(e):
    f = e["f"]
    return e["source"] == "ICS" and ((f.get("proto") == "modbus" and f.get("func") == "write") or
                                      (f.get("proto") == "s7comm" and f.get("func") == "download") or
                                      (f.get("proto") == "dnp3" and f.get("func") == "write"))


def _rule(rid):
    return next(r for r in data.RULES if r["id"] == rid)


# --------------------------------------------------------------------------- declarative matcher
# A rule may carry a `when` block (schema.When) instead of bespoke Python. The engine
# evaluates it generically, so adding a detection is a config change — no code release.
def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _pred_ok(p: dict, f: dict) -> bool:
    val = f.get(p["f"])
    if "present" in p and p["present"]:
        return val is not None
    if "absent" in p and p["absent"]:
        return val is None
    if val is None and any(k in p for k in ("eq", "in", "contains", "regex", "gt", "lt", "gte", "lte")):
        return False
    s = str(val) if val is not None else ""
    if "eq" in p and p["eq"] is not None and s != str(p["eq"]):
        return False
    if "neq" in p and p["neq"] is not None and s == str(p["neq"]):
        return False
    if "in" in p and p["in"] is not None and s not in [str(x) for x in p["in"]]:
        return False
    if "nin" in p and p["nin"] is not None and s in [str(x) for x in p["nin"]]:
        return False
    if "contains" in p and p["contains"] is not None and str(p["contains"]) not in s:
        return False
    if "regex" in p and p["regex"] is not None and not re.search(p["regex"], s):
        return False
    for op, fn in (("gt", lambda a, b: a > b), ("lt", lambda a, b: a < b),
                   ("gte", lambda a, b: a >= b), ("lte", lambda a, b: a <= b)):
        if op in p and p[op] is not None:
            n = _num(val)
            if n is None or not fn(n, float(p[op])):
                return False
    return True


def _ctx_ok(flag: str, e: dict) -> bool:
    f = e["f"]
    sa, da = e.get("srcAsset"), e.get("dstAsset")
    if flag == "src_unknown":
        return not (asset_of(f.get("src")) or asset_of(f.get("src_ip")))
    if flag == "src_not_eng":
        return not (sa and sa.get("name") in data.ENG_ALLOW)
    if flag == "dst_isolated":
        return bool(da and (da.get("isolated") or re.search(r"Safety|SIS", da.get("role", "") + da.get("zone", ""), re.I)))
    if flag == "dst_exposed":
        return bool(da and da.get("exposed"))
    if flag == "src_level_ge_4":
        return bool(sa and sa.get("level", 0) >= 4)
    if flag == "dst_level_le_2":
        return bool(da and da.get("level", 9) <= 2)
    if flag == "nonmaint":
        return not _in_maint(e["t"])
    if flag == "cross_zone":
        return bool(sa and da and sa.get("zone") and da.get("zone") and sa.get("zone") != da.get("zone"))
    if flag == "novel_control":
        # True when this (src, dst, class) control op is NOT in the learned-good
        # control_flows baseline — so a known operator write is suppressed, a new one fires.
        known = {tuple(str(x) for x in row) for row in ((getattr(data, "BASELINES", {}) or {}).get("control_flows", []) or [])}
        if not known:
            return True                 # no baseline learned yet -> treat all as novel
        sname = (sa or {}).get("name") or (f.get("src") or "")
        dname = (da or {}).get("name") or (f.get("dst") or "")
        return (str(sname), str(dname), str(f.get("fclass") or "")) not in known
    return True


def _tmpl(det: str, e: dict) -> str:
    f = e["f"]
    if not det:
        return e.get("summary") if isinstance(e.get("summary"), str) else ""
    out = det
    out = out.replace("{src}", str(f.get("src") or f.get("src_ip") or "")) \
             .replace("{dst}", str(f.get("dst") or f.get("asset") or f.get("target") or "")) \
             .replace("{srcName}", (e.get("srcAsset") or {}).get("name") or str(f.get("src") or "")) \
             .replace("{dstName}", (e.get("dstAsset") or {}).get("name") or str(f.get("dst") or ""))
    for m in re.findall(r"\{f\.([A-Za-z0-9_]+)\}", out):
        out = out.replace("{f." + m + "}", str(f.get(m, "")))
    return out


def _when_eval(w: dict, e: dict) -> bool:
    if not w:
        return False
    src = w.get("src", "any")
    if src != "any" and e["source"] != src:
        return False
    for p in w.get("all", []):
        if not _pred_ok(p, e["f"]):
            return False
    anyp = w.get("any", [])
    if anyp and not any(_pred_ok(p, e["f"]) for p in anyp):
        return False
    for flag in w.get("ctx", []):
        if not _ctx_ok(flag, e):
            return False
    return True


def _when_match(rule: dict, e: dict) -> bool:
    return _when_eval(rule.get("when"), e)


# --------------------------------------------------------------------------- protocol function registry
def _func_meta(proto: str, func):
    """(code, name, class) for a (proto, func) using the config registry."""
    p = (getattr(data, "PROTOCOLS", {}) or {}).get(proto)
    if not p:
        return (str(func) if func is not None else None, None, None)
    token = str(func)
    code = (p.get("aliases", {}) or {}).get(token, token)
    fns = p.get("functions", {}) or {}
    meta = fns.get(code) or fns.get(token)
    if isinstance(meta, (list, tuple)) and len(meta) >= 2:
        return (code, meta[0], meta[1])
    return (code, None, None)


def _enrich(e: dict):
    """Derive fcode/fname/fclass from the protocol registry and asset vendor/model,
    so detections can match a CLASS of operations and the right equipment."""
    f = e["f"]
    if e["source"] == "ICS" and f.get("proto") and f.get("func") is not None:
        code, name, cls = _func_meta(f["proto"], f["func"])
        if code is not None:
            f.setdefault("fcode", code)
        if name:
            f.setdefault("fname", name)
        if cls:
            f.setdefault("fclass", cls)
    if e.get("dstAsset"):
        f.setdefault("dst_vendor", e["dstAsset"].get("vendor", "") or "")
        f.setdefault("dst_role", e["dstAsset"].get("role", "") or "")
    if e.get("srcAsset"):
        f.setdefault("src_vendor", e["srcAsset"].get("vendor", "") or "")


# --------------------------------------------------------------------------- stateful engines (config-driven)
def _key_of(e: dict, fields: list) -> tuple:
    """Canonical key for stateful engines. Endpoint fields resolve to the stable
    asset NAME when known (so keys match whether telemetry carries an IP or a name,
    and match what baseline_learn records)."""
    out = []
    for k in fields:
        v = e["f"].get(k)
        if v is None and k in ("source", "host", "t"):
            v = e.get(k)
        if k in ("src", "dst", "asset", "target", "src_ip"):
            a = asset_of(v)
            if a:
                v = a["name"]
        out.append(str(v) if v is not None else "")
    return tuple(out)


def _window(events: list) -> list:
    """Windowed threshold engine: a rule's `win` fires when `count` events matching
    its `when` share the `by` key within `within` seconds (scans, floods, brute force)."""
    out = []
    for r in data.RULES:
        w = r.get("win")
        if not w:
            continue
        cand = [e for e in events if _when_match(r, e)]
        if not cand:
            continue
        by = w.get("by", ["src"])
        cnt = int(w.get("count", 5))
        within = float(w.get("within", 60))
        groups = {}
        for e in cand:
            groups.setdefault(_key_of(e, by), []).append(e)
        for key, evs in groups.items():
            evs.sort(key=lambda x: x["t"])
            i = 0
            for j in range(len(evs)):
                while evs[j]["t"] - evs[i]["t"] > within:
                    i += 1
                n = j - i + 1
                if n >= cnt:
                    win_evs = evs[i:j + 1]
                    det = _tmpl(r.get("det", ""), win_evs[-1]).replace("{count}", str(n)) or f"{n} events in {int(within)}s"
                    out.append((r["id"], win_evs[-3:], det))
                    break
    return out


def _sequence(events: list) -> list:
    """Declarative multi-stage correlation: a rule's `seq.stages` (each a `when`)
    must occur in order, sharing `seq.by`, within `seq.within` seconds."""
    out = []
    ordered = sorted(events, key=lambda e: e["t"])
    for r in data.RULES:
        sq = r.get("seq")
        if not sq:
            continue
        stages = sq.get("stages", [])
        if len(stages) < 2:
            continue
        within = float(sq.get("within", 3600))
        by = sq.get("by", ["src"])
        starts = [e for e in ordered if _when_eval(stages[0], e)]
        fired = False
        for e0 in starts:
            k0, t0, last, chain, ok = _key_of(e0, by), e0["t"], e0, [e0], True
            for st in stages[1:]:
                nxt = next((e for e in ordered if e["t"] >= last["t"] and e["t"] - t0 <= within
                            and _key_of(e, by) == k0 and _when_eval(st, e)), None)
                if not nxt:
                    ok = False
                    break
                chain.append(nxt)
                last = nxt
            if ok:
                out.append((r["id"], chain, _tmpl(r.get("det", ""), chain[-1]) or f"staged sequence {r['id']}"))
                fired = True
                break
        if fired:
            continue
    return out


def _baseline(events: list) -> list:
    """First-seen engine: a rule's `baseline` fires when an event matching its `when`
    presents a `by` tuple not in the learned-good baseline set (data.BASELINES)."""
    out = []
    known = getattr(data, "BASELINES", {}) or {}
    seen = set()
    for r in data.RULES:
        b = r.get("baseline")
        if not b:
            continue
        by = b.get("by", ["src", "proto", "fclass"])
        kset = {tuple(str(x) for x in row) for row in (known.get(b.get("set", "flows"), []) or [])}
        for e in events:
            if not _when_match(r, e):
                continue
            key = _key_of(e, by)
            if key in kset or (r["id"], key) in seen:
                continue
            seen.add((r["id"], key))
            out.append((r["id"], [e], _tmpl(r.get("det", ""), e) or ("first-seen " + "/".join(key))))
    return out


def detect(events):
    alerts = []

    def fire(rid, evs, detail):
        alerts.append({"rule": _rule(rid), "events": evs, "t": evs[-1]["t"], "detail": detail})

    fails = {}
    for e in events:
        f = e["f"]
        if e["source"] == "WIN" and f.get("EventID") == "4625":
            fails.setdefault(f.get("user"), []).append(e)
        if e["source"] == "WIN" and f.get("EventID") == "4624":
            fl = [x for x in fails.get(f.get("user"), []) if e["t"] - x["t"] < 15 * 60]
            if len(fl) >= 5:
                fire("CTX-IT-01", fl + [e], f"{len(fl)} failures then success for {f.get('user')} from {f.get('src_ip')}")
        if e["source"] == "EDR" and "credential" in (f.get("alert") or ""):
            fire("CTX-IT-02", [e], f"Credential access alert on {f.get('host')}")
        if _is_write(e) and not (e["srcAsset"] and e["srcAsset"]["name"] in data.ENG_ALLOW):
            fire("CTX-P-01", [e], f"{f.get('proto')} write to {(e['dstAsset'] or {}).get('name') or f.get('dst')} from {(e['srcAsset'] or {}).get('name') or f.get('src')}")
        if e["source"] == "ICS" and f.get("func") == "download" and not (e["srcAsset"] and e["srcAsset"]["name"] in data.ENG_ALLOW):
            fire("CTX-P-02", [e], f"Program download to {(e['dstAsset'] or {}).get('name') or f.get('dst')}")
        if e["source"] == "ICS" and f.get("func") == "download" and not _in_maint(e["t"]):
            fire("CTX-B-03", [e], f"Engineering download to {(e['dstAsset'] or {}).get('name') or f.get('dst')} outside maintenance window")
        if e["source"] == "ICS" and f.get("func") == "cpu_stop":
            fire("CTX-P-03", [e], f"{(e['dstAsset'] or {}).get('name') or f.get('dst')} put into STOP")
        if e["source"] == "ICS" and f.get("func") == "firmware_update":
            fire("CTX-P-04", [e], f"Firmware sent to {(e['dstAsset'] or {}).get('name') or f.get('dst')}")
        if e["source"] == "ICS" and f.get("func") == "cold_restart":
            fire("CTX-P-05", [e], f"Restart command to {(e['dstAsset'] or {}).get('name') or f.get('dst')}")
        if e["source"] == "ICS" and f.get("proto") == "tristation":
            fire("CTX-P-11", [e], f"Safety controller change on {(e['dstAsset'] or {}).get('name') or f.get('dst')}")
        if e["source"] == "ICS" and f.get("func") == "device_id" and not asset_of(f.get("src")):
            fire("CTX-P-13", [e], f"Unknown host {f.get('src')} probing {(e['dstAsset'] or {}).get('name') or f.get('dst')}")
        if e["source"] == "HIST" and not f.get("action"):
            a = asset_of(f.get("asset"))
            env = a and a.get("envelope", {}).get(f.get("tag"))
            if env:
                v = float(f.get("new"))
                if v < env[0] or v > env[1]:
                    fire("CTX-F-01", [e], f"{f.get('tag')} set to {v:g} {f.get('unit','')}; safe range {env[0]}-{env[1]}")
        if e["source"] == "HIST" and f.get("action") == "widened":
            fire("CTX-F-04", [e], f"{f.get('tag')} alarm limit widened {f.get('old')}->{f.get('new')}")
        if e["source"] == "ICS" and f.get("func") == "read" and f.get("count"):
            base = data.READ_BASELINE.get((e["srcAsset"] or {}).get("name"), 0)
            if int(f["count"]) > max(base * 1.5, 100):
                fire("CTX-B-02", [e], f"{f['count']} tag reads from {(e['srcAsset'] or {}).get('name') or f.get('src')}; baseline {base}")
        if e["source"] == "WIFI" and f.get("type") == "deauth" and int(f.get("count", 0)) >= 50:
            fire("CTX-B-04", [e], f"{f['count']} de-auth frames at {f.get('sensor')}")
        if e["source"] == "FW" and f.get("action") == "allow":
            s_, d_ = asset_of(f.get("src")), asset_of(f.get("dst"))
            if s_ and d_ and s_["level"] >= 4 and d_["level"] <= 2:
                fire("CTX-G-01", [e], f"{s_['name']} (L{s_['level']}) reached {d_['name']} (L{d_['level']})")
        if e["source"] == "AUTH" and f.get("result") == "success":
            a = asset_of(f.get("host"))
            if a and a.get("exposed"):
                fire("CTX-G-03", [e], f"Login to internet-exposed {a['role']} {a['name']} from {f.get('src_ip')}")
        if e["source"] == "EDR" and "ransomware" in (f.get("alert") or ""):
            a = asset_of(f.get("host"))
            if a and re.search(r"HMI|Engineering", a["role"]):
                fire("CTX-G-04", [e], f"Ransomware precursor on {a['role']} {a['name']}")
        if e["source"] == "MQTT" and (f.get("broker") == "unknown" or not asset_of(f.get("dst"))):
            fire("CTX-I-01", [e], f"{(e['srcAsset'] or {}).get('name') or f.get('src')} beaconing MQTT to {f.get('dst')}" + ((" (" + f["broker"] + ")") if f.get("broker") else ""))
        if e["source"] == "IOT" and f.get("alert") == "default_credentials":
            fire("CTX-I-02", [e], f"{f.get('host')} exposed with default credentials from {f.get('src_ip') or 'internet'}")
        if e["source"] == "ICS" and f.get("proto") == "iec104" and f.get("func") in ("single_command", "double_command", "c_sc", "c_dc", "breaker_open", "breaker_close") and (not asset_of(f.get("src")) or (e["srcAsset"] or {}).get("level", 0) >= 4):
            fire("CTX-P-06", [e], f"IEC-104 {f.get('func')} to {(e['dstAsset'] or {}).get('name') or f.get('dst')} from non-SCADA source {f.get('src')}")
        if e["source"] == "ICS" and f.get("proto") == "goose" and (f.get("publisher") == "unknown" or f.get("stnum_jump") == "true"):
            fire("CTX-P-07", [e], f"GOOSE anomaly from {f.get('src')} to {(e['dstAsset'] or {}).get('name') or f.get('dst')}")
        if e["source"] == "ICS" and f.get("func") in ("general_interrogation", "interrogation"):
            fire("CTX-P-10", [e], f"IEC-104 interrogation sweep from {f.get('src')}")
        if e["source"] == "HIST" and f.get("limit") and float(f.get("new")) > float(f.get("limit")):
            fire("CTX-F-05", [e], f"{f.get('tag')} {f.get('new')}{f.get('unit','')} exceeds regulatory limit {f.get('limit')}")
        if e["source"] == "IOT" and f.get("alert") in ("botnet_scan", "ddos"):
            fire("CTX-I-07", [e], f"IoT botnet behaviour on {f.get('host')}: {f.get('alert')}")
        if e["source"] == "WIN" and f.get("EventID") == "7045" and re.search(r"remote_exec|psexesvc|paexec", f.get("service") or "", re.I) and f.get("src_ip") and (asset_of(f.get("src_ip")) or {}).get("level", 0) >= 4:
            fire("CTX-IT-03", [e], f"{f.get('service')} created on {f.get('host')} from {(asset_of(f.get('src_ip')) or {}).get('name') or f.get('src_ip')}")
        if e["source"] == "ICS" and f.get("proto") in ("enipcip", "cip") and f.get("func") in ("download", "mode_change"):
            fire("CTX-P-08", [e], f"CIP {f.get('func')} to {(e['dstAsset'] or {}).get('name') or f.get('dst')}")
        if e["source"] == "ICS" and f.get("proto") == "opcua" and f.get("func") in ("write", "method") and not asset_of(f.get("src")):
            fire("CTX-P-09", [e], f"OPC UA {f.get('func')} to {(e['dstAsset'] or {}).get('name') or f.get('dst')} from unknown client {f.get('src')}")

    # sequence: vendor session -> controller change (4h)
    for s in [e for e in events if e["source"] == "RA" and e["f"].get("action") == "session_start"]:
        ch = [e for e in events if e["source"] == "ICS" and e["f"].get("func") in ("download", "cpu_stop", "firmware_update")
              and e["srcAsset"] and e["srcAsset"]["name"] == s["f"].get("target") and s["t"] <= e["t"] < s["t"] + 4 * H]
        if ch:
            fire("CTX-G-02", [s] + ch, f"Vendor {s['f'].get('vendor')} session to {s['f'].get('target')}; {len(ch)} controller change(s) followed")
    # sequence: discovery -> control (24h)
    for d in [e for e in events if e["source"] == "ICS" and e["f"].get("func") in ("read", "device_id")]:
        c = next((e for e in events if _is_write(e) and e["f"].get("src") == d["f"].get("src") and e["t"] > d["t"] and e["t"] - d["t"] < 24 * H), None)
        if c:
            fire("CTX-S-01", [d, c], f"Discovery then control write from {d['f'].get('src')}")
    # sequence: exposed asset used
    for a in [e for e in events if e["source"] == "AUTH" and e["f"].get("result") == "success" and (asset_of(e["f"].get("host")) or {}).get("exposed")]:
        fire("CTX-S-02", [a], f"Internet-exposed {(asset_of(a['f'].get('host')) or {}).get('name')} (OT-ASM exposure) logged into from {a['f'].get('src_ip')}")
    # sequence: SIS tamper + process change (6h)
    sis = next((e for e in events if e["source"] == "ICS" and e["f"].get("proto") == "tristation"), None)
    if sis:
        pc = next((e for e in events if e["source"] == "HIST" and not e["f"].get("action") and abs(e["t"] - sis["t"]) < 6 * H), None)
        if pc:
            fire("CTX-S-03", [sis, pc], "Safety-system change plus process setpoint change within 6h")

    # S-04: breaker commands to 2+ devices within 5 min
    brk = [ev for ev in events if ev["source"] == "ICS" and ev["f"].get("proto") == "iec104" and ev["f"].get("func") in ("single_command", "double_command", "c_sc", "c_dc", "breaker_open", "breaker_close")]
    for i in range(len(brk)):
        grp = [x for x in brk if abs(x["t"] - brk[i]["t"]) < 5 * 60]
        if len({x["f"].get("dst") for x in grp}) >= 2:
            fire("CTX-S-04", grp[:3], f"{len(grp)} breaker commands to {len({x['f'].get('dst') for x in grp})} devices within 5 min")
            break
    # S-05: IT credential compromise then OT write from same host (72h)
    cred = [a for a in alerts if a["rule"]["id"] in ("CTX-IT-01", "CTX-IT-02")]
    for w in [ev for ev in events if _is_write(ev)]:
        h = w["srcAsset"]["name"] if w["srcAsset"] else None
        c = next((a for a in cred if a["t"] <= w["t"] and w["t"] - a["t"] < 72 * H
                  and any(ev["f"].get("host") == h or (ev["srcAsset"] or {}).get("name") == h for ev in a["events"])), None)
        if c:
            fire("CTX-S-05", [c["events"][-1], w], f"{c['rule']['id']} on {h}, then controller write after {round((w['t']-c['t'])/60)} min")
    # S-06: ransomware precursor on OT host alongside active controller manipulation
    rw = next((a for a in alerts if a["rule"]["id"] == "CTX-G-04"), None)
    if rw:
        ot = next((a for a in alerts if a["rule"]["dom"] == "ot" and a["rule"]["kc"] in ("execute", "modify", "impact") and abs(a["t"] - rw["t"]) < 72 * H), None)
        if ot:
            fire("CTX-S-06", [rw["events"][0], ot["events"][0]], "Ransomware precursor on an OT host alongside active controller manipulation")

    # declarative, config-driven detections: every rule carrying a `when` block is
    # evaluated generically here — adding a detection is a config change, no code.
    # Deduped per (rule, src, dst) so a noisy feed can't flood identical alerts.
    _seen = set()
    # single-event rules only — stateful rules (win/seq/baseline) are handled below
    _declarative = [r for r in data.RULES if r.get("when")
                    and not (r.get("win") or r.get("seq") or r.get("baseline"))]
    for e in events:
        f = e["f"]
        for r in _declarative:
            if not _when_match(r, e):
                continue
            key = (r["id"], f.get("src") or f.get("src_ip"), f.get("dst") or f.get("asset") or f.get("target"))
            if key in _seen:
                continue
            _seen.add(key)
            fire(r["id"], [e], _tmpl(r.get("det", ""), e))

    # stateful, config-driven engines: windowed thresholds, declarative sequences,
    # first-seen baselines — the capabilities a single-event matcher cannot provide.
    for rid, evs, detail in _window(events):
        fire(rid, evs, detail)
    for rid, evs, detail in _sequence(events):
        fire(rid, evs, detail)
    for rid, evs, detail in _baseline(events):
        fire(rid, evs, detail)

    # physics / process-aware engine (config-driven models): rate-of-change,
    # interlock mismatch, safety-trip tampering, loss-of-view flatline.
    for rid, evs, detail in physics.evaluate(events):
        fire(rid, evs, detail)

    for i, a in enumerate(alerts):
        a["id"] = f"A{i+1}"
        a["ents"] = _entities(a)
        a["score"] = _score(a)
    alerts.sort(key=lambda x: x["t"])
    return alerts


def _entities(a):
    s = set()
    for e in a["events"]:
        if e["user"] and e["source"] != "RA":
            s.add("user:" + e["user"])
        if e["source"] == "RA":
            s.add("host:" + e["f"].get("target", ""))
        elif e["srcAsset"]:
            s.add("host:" + e["srcAsset"]["name"])
        elif e["f"].get("src") and not asset_of(e["f"]["src"]):
            s.add("ip:" + e["f"]["src"])
        if e["source"] in ("WIN", "EDR", "AUTH") and e["f"].get("host"):
            s.add("host:" + e["f"]["host"])
        if e["dstAsset"]:
            s.add("host:" + e["dstAsset"]["name"])
    return sorted(s)


def _score(a):
    crit, exp = 2, 0
    for e in a["events"]:
        for x in (e["dstAsset"], e["srcAsset"]):
            if x:
                crit = max(crit, x["crit"])
                if x.get("exposed"):
                    exp = max(exp, 15)
                if x.get("kev"):
                    exp = max(exp, 10)
    return min(100, round(data.SEVW[a["rule"]["sev"]] * crit * 4.2) + exp)


def correlate(alerts):
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(alerts)):
        for j in range(i + 1, len(alerts)):
            if abs(alerts[i]["t"] - alerts[j]["t"]) > 72 * H:
                continue
            if set(alerts[i]["ents"]) & set(alerts[j]["ents"]):
                parent[find(i)] = find(j)

    groups = {}
    for i, a in enumerate(alerts):
        groups.setdefault(find(i), []).append(a)

    incidents = []
    for k, al in enumerate(groups.values()):
        tactics = set()
        for a in al:
            for t in a["rule"]["tech"]:
                if t in data.TECH:
                    for x in data.TECH[t][2]:
                        tactics.add(data.TECH[t][1] + ":" + x)
        doms = set(a["rule"]["dom"] for a in al)
        mx = max(a["score"] for a in al)
        score = min(100, mx + max(0, len(tactics) - 1) * 2 + (6 if "x" in doms else 0))
        sev = "Critical" if score >= 80 else "High" if score >= 55 else "Medium" if score >= 30 else "Low"
        evs = sorted({e["id"]: e for a in al for e in a["events"]}.values(), key=lambda e: e["t"])
        assets = sorted({e["dstAsset"]["name"] for e in evs if e["dstAsset"]})
        actions = suggest_actions(al)
        cross = "x" in doms
        rec = ("Capture evidence, contain the source at the IT/OT conduit, and recommend process-side actions for plant approval."
               if cross or sev == "Critical" else "Investigate and monitor; no autonomous controller action required.")
        incidents.append({
            "id": f"INC-{4100 + k}", "score": score, "sev": sev,
            "title": "Intrusion progressing into the control network" if cross else al[0]["rule"]["name"],
            "doms": sorted(doms), "assets": assets, "status": "Open",
            "start": evs[0]["t"], "end": evs[-1]["t"],
            "alerts": [slim_alert(a) for a in al],
            "kill_chain": kill_chain_of(al),
            "attack_path": attack_path(al),
            "recommendation": rec,
            "suggested_actions": actions,
        })
    incidents.sort(key=lambda i: -i["score"])
    return incidents


def suggest_actions(al):
    """Proactive next-action prompts for an incident, from its rules' playbooks."""
    pbs = []
    for a in al:
        pb = a["rule"]["pb"]
        if pb not in pbs:
            pbs.append(pb)
    steps, seen = [], set()
    for pb in pbs:
        p = data.PLAYBOOKS.get(pb)
        if not p:
            continue
        for tier, text in p["steps"]:
            if text in seen:
                continue
            seen.add(text)
            steps.append({"tier": tier, "action": text, "approval": data.TIER_RULE[tier],
                          "auto": tier <= 1})
    steps.sort(key=lambda s: s["tier"])
    return steps[:5]


def kill_chain_of(alerts):
    out = []
    for p in data.KC_PHASES:
        hits = [a for a in alerts if a["rule"]["kc"] == p["k"]]
        out.append({"phase": p["name"], "stage": p["s"], "reached": bool(hits), "detections": len(hits)})
    return out


def attack_path(alerts):
    steps = []
    for a in sorted(alerts, key=lambda x: x["t"]):
        ev = a["events"][-1]
        if ev["source"] == "RA":
            src, dst = ev["f"].get("src"), ev["f"].get("target")
        else:
            src = (ev["srcAsset"] or {}).get("name") or ev["f"].get("src") or ev["f"].get("src_ip") or ev["f"].get("by")
            dst = (ev["dstAsset"] or {}).get("name") or ev["f"].get("dst") or ev["f"].get("target") or ev["host"]
        if not dst:
            continue
        if not src:
            src = dst
        phase = next((p["name"] for p in data.KC_PHASES if p["k"] == a["rule"]["kc"]), "-")
        steps.append({"from": src, "to": dst, "ts": ev["ts"], "rule": a["rule"]["id"],
                      "name": a["rule"]["name"], "sev": a["rule"]["sev"], "tech": a["rule"]["tech"], "kill_chain": phase})
    return steps


def slim_alert(a):
    return {"id": a["id"], "rule_id": a["rule"]["id"], "name": a["rule"]["name"], "engine": a["rule"]["eng"],
            "severity": a["rule"]["sev"], "domain": a["rule"]["dom"], "tech": a["rule"]["tech"],
            "iec_62443": a["rule"]["sr"], "kill_chain": a["rule"]["kc"], "score": a["score"],
            "detail": a["detail"], "ts": a["events"][-1]["ts"]}


def analyse(text: str):
    events, bad = parse(text)
    alerts = detect(events)
    incidents = correlate(alerts)
    return {"events": events, "bad": bad, "alerts": alerts, "incidents": incidents}
