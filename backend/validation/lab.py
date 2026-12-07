# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — OT detection validation lab.

A repeatable harness that answers the question a rule COUNT cannot: *are the
detections effective?* It runs a labelled corpus (backend/validation/corpus.yaml)
through the real engine and measures, against human-asserted ground truth:

* detection rate   — malicious scenarios that fired at/above their labelled severity
* false positives  — benign baselines that stayed silent (any alert is an FP)
* latency          — engine wall-clock per scenario (mean / p95)
* ATT&CK-for-ICS coverage — distinct ICS techniques exercised by the corpus vs the catalog

Run it:  python -m validation.lab            # prints a markdown report
         python -m validation.lab --json out.json
The report is evidence you can hand an auditor or a prospect; it is NOT a claim
that the engine is validated against real field captures — that is the next
milestone (see docs/DETECTION_VALIDATION.md).
"""
from __future__ import annotations
import json
import os
import sys
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # backend/ on path
from app import data, engine  # noqa: E402

_CORPUS = Path(__file__).with_name("corpus.yaml")
_SEV_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def _logs_for(case: dict) -> str:
    if case.get("source") == "scenario":
        sc = data.SCENARIOS.get(case["id"])
        if not sc:
            raise KeyError(f"scenario '{case['id']}' not found in data.SCENARIOS")
        return sc["logs"]
    return case.get("logs", "")


def _ics_techs(result: dict) -> set:
    out = set()
    for a in result["alerts"]:
        for t in (a["rule"].get("tech") or []):
            td = data.TECH.get(t)
            if td and len(td) > 1 and td[1] == "ics":
                out.add(t)
    return out


def _max_sev(result: dict) -> str:
    best = 0
    for i in result["incidents"]:
        best = max(best, _SEV_RANK.get(i.get("sev", "Low"), 0))
    for name, rank in _SEV_RANK.items():
        if rank == best:
            return name
    return "none"


def _pctl(xs: list, p: float) -> float:
    if not xs:
        return 0.0
    s = sorted(xs)
    k = min(len(s) - 1, int(round((p / 100) * (len(s) - 1))))
    return s[k]


def run(corpus_path: Path = _CORPUS) -> dict:
    corpus = yaml.safe_load(corpus_path.read_text())
    cases, latencies, exercised = [], [], set()
    catalog_ics = {k for k, v in data.TECH.items() if len(v) > 1 and v[1] == "ics"}

    # positives --------------------------------------------------------------
    pos_pass = 0
    for c in corpus.get("positives", []):
        logs = _logs_for(c)
        t0 = time.perf_counter()
        r = engine.analyse(logs)
        dt = (time.perf_counter() - t0) * 1000
        latencies.append(dt)
        techs = _ics_techs(r); exercised |= techs
        sev = _max_sev(r)
        ok = (len(r["alerts"]) >= c.get("min_alerts", 1)
              and _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(c.get("min_severity", "Low"), 1))
        pos_pass += ok
        cases.append({"id": c["id"], "kind": "malicious", "pass": ok,
                      "alerts": len(r["alerts"]), "min_alerts": c.get("min_alerts", 1),
                      "severity": sev, "min_severity": c.get("min_severity", "Low"),
                      "ics_techniques": len(techs), "latency_ms": round(dt, 2),
                      "note": c.get("note", "")})

    # negatives --------------------------------------------------------------
    neg_pass, spurious = 0, 0
    for c in corpus.get("negatives", []):
        t0 = time.perf_counter()
        r = engine.analyse(c.get("logs", ""))
        dt = (time.perf_counter() - t0) * 1000
        latencies.append(dt)
        n = len(r["alerts"])
        spurious += n
        ok = n == 0
        neg_pass += ok
        cases.append({"id": c["id"], "kind": "benign", "pass": ok, "alerts": n,
                      "latency_ms": round(dt, 2), "note": c.get("note", "")})

    npos = len(corpus.get("positives", []))
    nneg = len(corpus.get("negatives", []))
    return {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "engines": len(getattr(__import__("app.schema", fromlist=["ENGINES"]), "ENGINES")),
        "rules": len(data.RULES),
        "positives": npos, "negatives": nneg,
        "detection_rate": round(pos_pass / npos, 3) if npos else 0.0,
        "false_positive_rate": round((nneg - neg_pass) / nneg, 3) if nneg else 0.0,
        "spurious_alerts": spurious,
        "latency_ms": {"mean": round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
                       "p95": round(_pctl(latencies, 95), 2), "max": round(max(latencies), 2) if latencies else 0.0},
        "attack_coverage": {"ics_techniques_exercised": len(exercised),
                            "ics_techniques_in_catalog": len(catalog_ics),
                            "coverage_pct": round(100 * len(exercised) / len(catalog_ics), 1) if catalog_ics else 0.0},
        "cases": cases,
    }


def to_markdown(rep: dict) -> str:
    L = [f"# Detection validation report — {rep['generated']}", "",
         f"- Engines: **{rep['engines']}** · Rules: **{rep['rules']}**",
         f"- Detection rate (malicious scenarios meeting their label): **{rep['detection_rate']*100:.0f}%** "
         f"({rep['positives']} scenarios)",
         f"- False-positive rate (benign baselines): **{rep['false_positive_rate']*100:.0f}%** "
         f"({rep['spurious_alerts']} spurious alert(s) over {rep['negatives']} baselines)",
         f"- Latency: mean **{rep['latency_ms']['mean']} ms**, p95 **{rep['latency_ms']['p95']} ms**, max {rep['latency_ms']['max']} ms",
         f"- ATT&CK-for-ICS coverage exercised by this corpus: **{rep['attack_coverage']['ics_techniques_exercised']}"
         f"/{rep['attack_coverage']['ics_techniques_in_catalog']}** ({rep['attack_coverage']['coverage_pct']}%)",
         "", "| Case | Type | Result | Alerts | Severity | ICS tech | Latency |",
         "|---|---|---|---|---|---|---|"]
    for c in rep["cases"]:
        res = "✅ pass" if c["pass"] else "❌ FAIL"
        sev = f"{c.get('severity','—')}≥{c.get('min_severity','—')}" if c["kind"] == "malicious" else "—"
        al = f"{c['alerts']}≥{c.get('min_alerts','')}" if c["kind"] == "malicious" else f"{c['alerts']} (want 0)"
        L.append(f"| {c['id']} | {c['kind']} | {res} | {al} | {sev} | "
                 f"{c.get('ics_techniques','—')} | {c['latency_ms']} ms |")
    L += ["", "> Coverage is the share of catalogued ICS techniques this corpus exercises, not a",
          "> claim of field-validated efficacy. Expand the corpus with real captures to raise it."]
    return "\n".join(L)


def main(argv=None):
    argv = argv or sys.argv[1:]
    rep = run()
    if "--json" in argv:
        out = Path(argv[argv.index("--json") + 1])
        out.write_text(json.dumps(rep, indent=2))
        print(f"wrote {out}")
    print(to_markdown(rep))
    # non-zero exit if any case failed — usable as a CI gate
    return 0 if all(c["pass"] for c in rep["cases"]) else 1


if __name__ == "__main__":
    os.environ.setdefault("NERVE_CONFIG_DIR",
                          str(Path(__file__).resolve().parents[2] / "config"))
    raise SystemExit(main())
