# RAT Flea Cortex™ — Railway Operations Blueprint

> Community Edition · © 2026 Sudheer Kumar · Apache-2.0
> How RAT Flea Cortex secures an end-to-end railway environment — stations, rolling stock, rail
> infrastructure and traction power — on one OT/IIoT/IoT SIEM + SOAR platform.

![RAT Flea Cortex railway reference architecture](img/railway-blueprint.png)

*Vector: `img/railway-blueprint.svg`. NERVE-PS = the native RAT Flea Cortex passive sensor (the equivalent of a
third-party OT probe), deployed read-only at each zone; it never transmits on the rail OT segment.*

## Short answer
**Yes.** RAT Flea Cortex covers the full railway operations picture — the same four segments, intelligence
feeds, SOC and SIEM shown in a typical OT-monitoring reference — and does more, because it is a **unified
SIEM + SOAR**, not a detect-and-notify monitor. RAT Flea Cortex already ships a rail scenario
(`rail-signalling` — IEC-104 points/signal manipulation) and a Rail sector in the console.

## How each railway segment is covered

### 1. Station Infrastructure
| System | How RAT Flea Cortex covers it |
|---|---|
| Building operations (BMS) | IIoT/IoT engine + baseline anomaly; BACnet/Modbus DPI |
| Logistics / freight | IT+IoT correlation; connector ingestion |
| Scanners / tracking (RFID) | IoT engine; asset auto-discovery |
| Surveillance / CCTV (IP cam) | IoT engine; exposure + rogue-device detection |

### 2. Rolling Stock
| System | How RAT Flea Cortex covers it |
|---|---|
| GSM-R mobile comms | Telemetry via connector/syslog; anomaly + boundary engine |
| On-board safety (ETCS / TCMS) | Protocol + sequence engine; **highest safety tier** |
| Passenger Wi-Fi (IoT) | IoT engine; segmentation/exposure checks |
| Inter-train safety comms | Sequence + boundary engine; integrity monitoring |
> **Rolling-stock detail:** NERVE-PS runs as a container/virtual sensor on-board or aggregates at the
> depot; its **72-hour store-and-forward** buffer (see the sensor spec) handles intermittent train uplink,
> back-filling events when the train reconnects — no data loss on the move.

### 3. Rail Infrastructure
| System | How RAT Flea Cortex covers it |
|---|---|
| Rail traction power (SCADA) | Protocol + **Physics engine** — flags unsafe setpoints |
| Traffic control sensors | Baseline + sequence engine |
| **Signalling systems (IEC-104)** | Protocol + Physics engine — **this is the shipped `rail-signalling` scenario**: detects unauthorized `single_command`/points manipulation |
| Tunnel ventilation (HVAC/SIS) | Sequence engine; controller-write ban on SIS |

### 4. Power Distribution Station
| System | How RAT Flea Cortex covers it |
|---|---|
| Power grid sensors (IEC-61850) | Protocol + Physics engine (MMS/GOOSE/SV DPI) |
| CCTV | IoT engine; exposure |
| Fire / safety monitoring (SIS) | **Highest safety tier**; never auto-actuated |
| Remote comms / telemetry | Boundary + exposure (OT-ASM) engine |

## Rail protocols RAT Flea Cortex decodes (to the process variable)
IEC 60870-5-104 (signalling), IEC 61850 MMS/GOOSE/SV (traction & grid), Modbus/TCP, DNP3, S7comm,
EtherNet/IP·CIP, OPC-UA, BACnet, PROFINET, TriStation (SIS), MQTT — see the passive-sensor spec.

## Data flow (per the blueprint)
1. **NERVE-PS** sensors at each zone (station, rolling stock, rail infra, power) capture traffic passively
   (SPAN/TAP/ERSPAN/broker) and run edge pre-detection.
2. Normalized events uplink (mTLS, outbound-only; **data-diode supported** for the signalling core) to the
   **RAT Flea Cortex Core** — detection, correlation, kill chain, exposure.
3. **Threat Intelligence** (STIX/TAXII, CISA KEV, MITRE ATT&CK for ICS) and **Asset Intelligence** (passive
   auto-discovery, firmware/EoL) enrich every event.
4. The **agentic AI** investigates incidents; **OT-safe SOAR** proposes a response, **simulates it on a
   process digital-twin**, and acts only within the protected safety tiers — **never writing to a
   signalling controller or SIS autonomously**.
5. The **Railway SOC** sees it all in the RAT Flea Cortex console / CISO dashboard; RAT Flea Cortex is the **built-in SIEM +
   SOAR** (and can still forward to an existing Splunk/Sentinel if the operator has one).

## Standards alignment
- **CLC/TS 50701 (EN 50701)** — railway cybersecurity — and **IEC 62443** zones/conduits, mapped in the
  Compliance module.
- Purdue-model segmentation with the IT/OT boundary enforced; passive-only collection on the safety-critical
  signalling segment.

## What RAT Flea Cortex adds over a detect-and-notify OT monitor
- **Agentic AI investigation** — not just alerts, but an autonomous investigation and a recommended action.
- **Physics-aware detection** — catches a protocol-valid but physically unsafe signalling/points/traction
  command (the core of the rail-signalling scenario).
- **Simulate-before-act OT-safe response** — proven safe on a process model first; controller-write ban and
  safety invariants are protected in config and cannot be weakened by any update, human or AI.
- **Config-driven, LLM-updatable engine** — new rail detections ship as configuration, not a vendor release.
- **Unified SIEM + SOAR + compliance** — one platform instead of a monitor plus a separate SIEM plus a SOAR.

## Deployment notes (railway-specific)
- One **NERVE-PS** per zone (station LAN, on-board/depot, trackside signalling, traction substation).
- Keep the signalling and SIS segments **passive-only**; use the data-diode uplink for the safety core.
- Size retention to the operator's evidence policy (TS 50701 / national rail regulator).
- The shipped build models this with the `rail-signalling` scenario; production connects the real per-zone
  sensor and log feeds to the ingestion API — engine, config, console and safety logic are unchanged.
