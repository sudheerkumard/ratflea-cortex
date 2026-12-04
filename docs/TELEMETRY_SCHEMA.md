# RAT Flea Cortex — normalized telemetry schema

> Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).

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

## Ingesting real decoder & syslog field names

Real OT decoders and relays don't emit the canonical names above — they emit
`function_code`, `start_address`, `register_count`, `transaction_id`, `rosctr`,
`service`/`class`/`instance`, `object: XCBR1.Pos.stVal`, `command: Batch Read`,
`device: D100`, `points`, and so on, often as **BSD syslog**:

```
<132>Nov 16 10:22:10 PLC02 protocol=ModbusTCP function_code=06 src=… dst=… event=UNAUTHORIZED_REGISTER_WRITE severity=HIGH
```

`config/engine/field_map.yaml` maps these onto the canonical schema at ingest, and the
engine accepts both RAT Flea Cortex's native line format and BSD syslog. Examples of what the
normalizer resolves:

| Real field / value | Canonical |
|---|---|
| `protocol=ModbusTCP`, `function_code=06`, `start_address=40001`, `register_count=10` | `proto=modbus`, `func=6` (`fclass=write`), `register=40001`, `count=10` |
| `protocol=S7COMM`, `rosctr=Job`, `function="Read Var"` | `proto=s7comm`, `func=read_var` (`fclass=read`) |
| `service="Get Attribute Single"`, `class=0x01` | `func=get_attribute_single` → `fcode=0x0E` (`fclass=read`) |
| `protocol="IEC 61850 MMS"`, `service=Read`, `object=XCBR1.Pos.stVal` | `proto=mms`, `func=read`, `object=…` |
| `protocol="MELSEC MC"`, `command="Batch Read"`, `device=D100`, `points=10` | `proto=melsec`, `func=batch_read`→`read_device`, `object=D100`, `count=10` |
| `event=PLC_PROGRAM_CHANGED` (vendor syslog, no protocol) | `source=ICS`, `func=download` |

A per-protocol regression set in these real formats lives in `samples/validation/`
(`expected.yaml` records the expected normalization and detections);
`backend/tests/test_field_mapping.py` enforces it.

## Wiring a real parser

1. Add the parser's field names to `config/engine/field_map.yaml` (`aliases`,
   `proto_values`, and — for event-only syslog — `event_func`). Config change, no code.
2. If the device uses function codes or tokens not yet in the registry, add them to
   `config/engine/protocols.yaml` (code → `[name, class]`, plus `aliases`).
3. Drop a capture into `samples/validation/` with its expected normalization + detections,
   and run `pytest tests/test_field_mapping.py` to lock it in.
4. Run a baseline window (`nervectl baseline-learn <logs> --apply`) so first-seen and
   windowed thresholds calibrate to the site (see `docs/BASELINING.md`).

## Getting real packet captures

To validate against real binary PCAPs (decode with Wireshark/`tshark` to these fields),
public ICS corpora include the Wireshark sample-captures wiki, the ITI `ICS-Security-Tools`
pcap repository, NETRESEC's 4SICS / PCAP4SICS datasets, and the `conduitscope` protocol
fixtures. RAT Flea Cortex ingests the decoded fields; the mapping above is what to decode them to.
