# NERVE Cortex — normalized telemetry schema

> Proprietary and unpublished work of Sudheer Kumar; patent application in preparation.

Every collector (passive DPI, syslog, adapters) normalizes to one line format the
engine parses. This is the contract detections are written against — a parser is
"wired" by mapping its output to these field names.

```
<ISO-8601 UTC timestamp> <SOURCE> key=value key=value …
```

`SOURCE` is the telemetry channel: `ICS` (OT protocol), `HIST` (historian/process),
`AUTH`, `WIN`, `EDR`, `FW`, `RA` (remote access), `WIFI`, `MQTT`, `IOT`.

## Common fields

| Field | Meaning |
|---|---|
| `src`, `dst` | source / destination — an IP or a known asset name (either resolves to the asset) |
| `src_ip`, `host`, `user` | IT/identity endpoints |
| `proto` | OT protocol: `modbus`, `dnp3`, `iec104`, `s7comm`, `enipcip`, `opcua`, `mms`, `goose`, `sv`, `bacnet`, `profinet`, `fins`, `melsec`, `hartip`, `tristation` |
| `func` | protocol function — a **numeric code** (`6`, `0x4D`, `46`) or a **token** (`write_single_register`, `cold_restart`) |
| `register`, `point`, `tag`, `node`, `object`, `area`, `block` | the addressed item (protocol-dependent) |
| `count`, `value`, `old`, `new`, `unit` | quantities |
| `action`, `result`, `reputation` | for `FW` / `AUTH` / intel-tagged flows |

## Derived at ingest (do not send; the engine computes them)

The engine enriches each `ICS` event from the function-code registry
(`config/engine/protocols.yaml`) and the asset graph:

| Derived field | From | Example |
|---|---|---|
| `fcode` | `proto` + `func` → canonical code | `write_single_register` → `6` |
| `fname` | registry name | `Write Single Register` |
| `fclass` | risk class | `read` / `write` / `program` / `admin` / `safety` / `config` / `recon` / `diagnostic` / `monitor` |
| `src_vendor`, `dst_vendor`, `dst_role` | asset graph | `Schneider M580`, `PLC — boiler` |

A detection matches `fclass` to cover a **class** of operations (any write to a
controller) and still names the exact `fcode`; vendor packs match `dst_vendor`.

## Wiring a real parser

1. Map the parser's output to the fields above (especially `proto` and `func`).
2. If the device uses function codes or tokens not yet in the registry, add them to
   `config/engine/protocols.yaml` (code → `[name, class]`, plus `aliases`). That is a
   config change — no code release.
3. Run a baseline window (`nervectl baseline-learn <logs> --apply`) so first-seen and
   windowed thresholds calibrate to the site (see `docs/BASELINING.md`).
