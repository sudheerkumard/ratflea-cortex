# NERVE Cortex — baseline learning & threshold calibration

> Proprietary and unpublished work of Sudheer Kumar; patent application in preparation.

Baselines and windowed thresholds are **learned from a telemetry window during
onboarding — not shipped by hand.** This is what lets a buyer trust the numbers: the
detections that depend on "normal" are calibrated to *their* plant, reproducibly.

## What is learned

From a window of live (or representative) telemetry, `baseline_learn.learn()` derives:

| Set | Key | Used by | Meaning |
|---|---|---|---|
| `flows` | (source, protocol, class) | `CTX-BASE-01` | the source→protocol→operation flows seen as normal |
| `asset_proto` | (asset, protocol) | `CTX-BASE-02` | which protocol each device normally speaks |
| `control_flows` | (source, dest, class) | `novel_control` ctx | known-good control operations (e.g. operator setpoint writes) |

Endpoints are keyed to stable **asset names** (the same canonical keying the engine
uses at detection time), so a flow matches whether telemetry carries an IP or a name.

## Threshold calibration

For every windowed rule (`win:`), the learner measures the **busiest normal window**
for that rule's candidate events and raises the rule's `count` above it (×1.5 + 1), so
steady-state traffic can't trip it while a real burst still does. Authored floors are
only ever raised, never lowered.

## The noise report

The learner also runs the engine over the supposedly-normal window and reports every
rule that fired — these are **tuning candidates**. On the shipped corpus the only
residual signals are the two that flag the deliberately internet-exposed HMI, i.e. a
real posture finding, not noise.

## Running it

```bash
# dry run — see what would be learned + calibrated + the noise report
nervectl baseline-learn samples/normal/baseline_window.log

# apply — write config/engine/baselines.yaml and raise calibrated thresholds, then reload
nervectl baseline-learn samples/normal/baseline_window.log --apply
nervectl reload
```

Or during onboarding over the API:

```
POST /api/onboarding/baseline/learn   {"logs": "<telemetry window>", "apply": true}
```

## Proven loop (shipped corpus)

| | Alerts on the normal window | Attack traces detected |
|---|---|---|
| Before learning | 28 (18 first-seen false positives) | — |
| **After learning** | **2** (both the exposed-HMI finding) | **11/11, 56 detections** |

`baselines.yaml` carries a generated header stating it is learned, not authored, and
`nervectl baseline-learn … --apply` regenerates it deterministically.
