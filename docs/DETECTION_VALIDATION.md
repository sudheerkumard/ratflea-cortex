# Detection Validation

A rule **count** (261) is not detection **efficacy**. This is how RAT Flea Cortex
measures the difference, repeatably, so the claim is evidence-backed.

## Run it

```bash
cd backend
NERVE_CONFIG_DIR=../config python -m validation.lab            # markdown report
NERVE_CONFIG_DIR=../config python -m validation.lab --json report.json
```

It also runs in CI as a gate (`backend/tests/test_validation.py`): any malicious
scenario that stops firing at its labelled severity, or any benign baseline that
starts raising an alert, fails the build. Exit code is non-zero if any case fails.

## What it measures

Against human-asserted ground truth in `backend/validation/corpus.yaml`:

| Metric | Meaning |
|---|---|
| **Detection rate** | malicious scenarios that fired at/above their labelled severity and alert floor |
| **False-positive rate** | benign baselines that raised *any* alert (should be 0) |
| **Latency** | engine wall-clock per scenario — mean / p95 / max |
| **ATT&CK-for-ICS coverage** | distinct ICS techniques the corpus exercises ÷ techniques in the catalog |

Ground truth is asserted from each scenario's documented adversary intent,
**independent of which exact rule fires** — so the test measures behaviour, not
itself.

## Current baseline (2026-12-07)

- Detection rate **100%** across 10 labelled attack scenarios (water, energy,
  oil & gas SIS, manufacturing ransomware, chemical dosing, IIoT botnet, and four
  rail scenarios).
- False-positive rate **0%** across 4 benign baselines (routine Modbus/DNP3/OPC-UA
  polls, normal interactive logon).
- Latency mean **~1.4 ms**, p95 **~1.4 ms** per scenario.
- ATT&CK-for-ICS coverage **46/81 (≈57%)** techniques exercised.

## Honest limitations (what this is NOT)

This is **regression-credible**, not **field-validated**:

1. The positive corpus is built from the engine's scenario library, not yet from
   independent real-world OT PCAPs.
2. Benign baselines are small and synthetic — a true FP rate needs days of real
   plant traffic replayed through the engine.
3. Latency is single-event, single-host; throughput under sustained high EPS is a
   separate load test.

## Next milestones

1. **Independent corpus** — real/captured OT PCAPs (and public ICS datasets),
   labelled by someone who did not write the rules.
2. **Volume & FP realism** — replay multi-day plant captures; report FP/day.
3. **Protocol-accuracy suite** — per-protocol decode correctness vs. reference captures.
4. **Third-party validation** — hand the harness and corpus to an external OT lab.
