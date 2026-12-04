# RAT Flea Cortex Passive Sensor (NERVE-PS) — Technical Specification v0.1

> RAT Flea Cortex™ — Community Edition · © 2026 Sudheer Kumar · Apache-2.0
> Closes gap **P0-1** in the OT-SIEM gap-remediation roadmap: own the collection layer instead of depending on third-party OT sensors.

## 1. Purpose and principle

NERVE-PS is a native, **passive, read-only** collection sensor for OT/ICS/IIoT networks. It gives RAT Flea Cortex its own eyes on the wire so a customer replacing Nozomi/Claroty has a RAT Flea Cortex sensor to replace it with — while RAT Flea Cortex stays **sensor-agnostic** and continues to ingest third-party sensors.

**Non-negotiable safety principle (enforced, not optional):** the sensor cannot transmit on a monitored OT segment. It is invisible on the wire. Any enrichment query ("smart polling") is explicitly allow-listed, read-only, rate-limited, and runs only from a separate management interface — never the SPAN/TAP interface. This mirrors the platform's controller-write ban and is a protected invariant.

## 2. Form factors

| Factor | Use | Notes |
|---|---|---|
| **Hardware appliance** | Plant / substation rack | Fanless, DIN-rail option; 2–8 monitoring NICs + 1 mgmt NIC; -40…70°C industrial variant |
| **Virtual sensor (OVA/qcow2)** | Virtualised OT DMZ | Receives a vSwitch mirror / ERSPAN |
| **Container (OCI)** | Edge gateway / k8s at L3 | For IIoT edge and brownfield compute |

All three run the same software image and register to the same RAT Flea Cortex core.

## 3. Collection paths

1. **SPAN / port mirror** — switch mirrors traffic to a monitoring NIC (primary method).
2. **Network TAP** — passive optical/copper tap for fully isolated capture where a mirror isn't trusted.
3. **ERSPAN / remote mirror** — encapsulated mirror for virtual/remote segments.
4. **Broker tap** — read-only subscription to an MQTT/OPC-UA broker for IIoT (subscribe-only ACL).

Monitoring NICs are configured **link-down on TX** (no ARP, no DHCP, no IP on the capture interface) so the sensor is undetectable and cannot inject.

## 4. Protocol decoding (deep packet inspection)

Native DPI to the **process-variable** level, not just flow metadata:

- Modbus/TCP, DNP3, IEC 60870-5-104, IEC 61850 (MMS/GOOSE/SV), S7comm/S7comm+, EtherNet/IP · CIP, OPC UA, BACnet, PROFINET, TriStation (SIS), MQTT.
- Extracts: source/dest, asset, function/command, register/point, **value + setpoint**, and session metadata — the fields the physics and protocol engines need.
- Unknown protocols: captured as flow records + raw payload reference; flagged for a parser request.

## 5. Native functions on the sensor

- **Passive asset discovery / fingerprinting** — builds inventory from observed traffic: device identity, vendor/model, **firmware version and end-of-life**, role, Purdue level estimate, protocols spoken. No scan.
- **Edge pre-detection** — runs the Protocol and a lightweight Physics residual check locally, so a protocol-valid-but-unsafe command is flagged even if the uplink to core is degraded (store-and-forward).
- **Safe smart-polling (optional, off by default)** — from the **management** interface only, an allow-listed set of read-only queries (identity, firmware, config-hash vs golden image) with per-device rate limits and automatic back-off on device stress.
- **Store-and-forward** — local ring buffer (configurable, e.g. 72 h) so no events are lost if the core link drops; back-pressure and any drop raise a SIEM-health alarm.

## 6. Uplink to RAT Flea Cortex core

- Normalised events (one schema) over **mTLS**, outbound-only, to the core or a regional collector; **one-way data diode supported** for air-gapped sites.
- Compression + batching; typical 10:1 reduction vs raw.
- Sensor health (NIC link, capture rate, buffer depth, clock sync) streamed to the **SIEM-health** view; config and parser updates pulled from the unified config (schema-validated, signed).

## 7. Security & integrity of the sensor itself

- Secure boot + signed images; measured boot attestation to core on enrolment.
- No inbound management on the capture plane; management plane is mTLS + RBAC, optionally out-of-band.
- Tamper-evident audit of every config change; the "cannot transmit on OT segment" and "polling is allow-listed read-only" invariants are protected config fields the sensor refuses to override.

## 8. Performance targets (reference appliance)

| Metric | Target |
|---|---|
| Sustained capture | ≥ 1 Gbps / ≥ 120k events/sec per appliance |
| DPI latency added | < 5 ms |
| Local buffer | ≥ 72 h at design load |
| Sensor availability | ≥ 99.98% |

## 9. How it plugs into the platform

- Appears in **Collection & sensors** (sensor list, mode, health) and feeds **Auto-discovery & firmware**.
- Discovered assets + firmware/EoL flow to **Asset inventory** and raise exposures in **Vulnerabilities**.
- Decoded process variables feed the **Physics** and **Protocol** detection engines and the pre-action simulation.
- Sensor health + buffer/back-pressure feed **SIEM health**; drops raise an incident.
- Everything the sensor runs (parsers, edge rules, poll allow-list, safety invariants) is delivered from the **unified config** — so a config update updates the fleet, and no update can enable transmit or un-allow-list a poll.

## 10. Build phases

1. **Phase 1 (MVP):** virtual + container sensor, SPAN capture, core protocol DPI (Modbus/DNP3/IEC-104/OPC UA/MQTT), passive discovery, mTLS uplink, health reporting.
2. **Phase 2:** hardware appliance, TAP/ERSPAN, full protocol set incl. IEC 61850 GOOSE/SV and TriStation, edge pre-detection + store-and-forward, data-diode uplink.
3. **Phase 3:** safe smart-polling, measured-boot attestation, regional collector tiering for MSSP/multi-site.

---
_This spec is the reference design for NERVE-PS; it is not a committed hardware BOM. Validate protocol coverage and performance against target customer environments during Phase 1._
