# RAT Flea Cortex — telemetry corpus

Representative (synthetic) telemetry for demos, tests, threshold calibration and
baseline seeding. **These are not a customer's data and not a shipped "known-good".**
In a real deployment the baseline window is learned from *live* telemetry during
onboarding (see [`docs/BASELINING.md`](../docs/BASELINING.md)).

Regenerate deterministically:

```bash
python3 samples/gen_corpus.py
```

## Layout

| Path | What |
|---|---|
| `normal/baseline_window.log` | ~15 min of normal OT traffic, all protocols interleaved, realistic cadences |
| `normal/<proto>.log` | the same window split per protocol (modbus, s7comm, opcua, iec104, dnp3, goose, bacnet, auth) |
| `attacks/<name>.log` | labeled attack traces — one short incident each |

## Attack traces

`modbus_scan` · `auth_bruteforce` · `umas_write` (Schneider) · `recon_then_write` ·
`firmware_then_restart` (Siemens) · `breaker_storm` (IEC-104) · `sis_tamper` (Triconex) ·
`goose_spoof` · `opcua_method` · `cip_forward_open_flood` · `dnp3_cold_restart`

## The point

Run the normal window through the engine **before** learning and it raises first-seen
noise; learn from it (`nervectl baseline-learn samples/normal/baseline_window.log --apply`)
and the normal window goes quiet while **every attack trace still fires**. That loop —
learn normal, suppress false positives, keep catching attacks — is what calibration is for.

Field names follow the normalized schema in [`docs/TELEMETRY_SCHEMA.md`](../docs/TELEMETRY_SCHEMA.md).
