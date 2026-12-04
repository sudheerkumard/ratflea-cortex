# RAT Flea Cortex™ — Product Overview

> Community Edition · © 2026 Sudheer Kumar · Apache-2.0 · Version 1.1

## In one line
RAT Flea Cortex is an open **OT / IIoT / IoT SIEM + SOAR** that detects, investigates and **safely
responds** to attacks on critical infrastructure — on a single config-driven engine an AI can update
without ever being able to weaken its safety.

## Who it's for
Operators of critical infrastructure and industrial environments — water, power, oil & gas, rail,
manufacturing — and the SOC/OT security teams and MSSPs who defend them.

## The problem
IT SIEMs (Splunk, Sentinel) can't read OT protocols or reason about a physical process. OT monitors
(Nozomi, Claroty, Dragos) see the network but stop at detect-and-notify — no safe automated response,
no unified SIEM+SOAR, no config-driven engine. Meanwhile 2026 ICS adversaries are mapping control loops
toward disruption, and fewer than 10% of OT networks have meaningful monitoring.

## What RAT Flea Cortex does differently
1. **Sees everything** — IT, OT and IIoT on one normalized pipeline, decoded to the process variable.
2. **Detects what others miss** — eight engines including a **physics/process-aware** engine that flags a
   protocol-valid but physically implausible command.
3. **Investigates on its own** — an **autonomous agentic AI** observes, correlates, enriches with live
   intel, predicts the next move, and simulates a response — then hands a person a decision.
4. **Responds safely** — every process-adjacent action is **simulated on a digital-twin first**; a hard
   controller-write ban and safety tiers mean the AI can never endanger the process.
5. **Is updatable as data** — the whole engine is one schema-validated config; a human, CLI or LLM can
   change it live, but **protected safety invariants can never be weakened** — the schema rejects it.

## The invention (Apache-2.0)
The defensible novelty is the **combination**: a config-driven, LLM-updatable engine + protected safety
invariants + physics-residual detection + simulate-before-act response. No competing product offers all
four together.

## Proof it works — coverage science
RAT Flea Cortex answers "how much are we securing?" with a live, measured score — ATT&CK-for-ICS coverage,
active-adversary TTP coverage, and a capability matrix versus the market — computed from the detection
library, not a slide.

## How it's delivered
Self-hosted in the customer's environment (on-prem, private cloud, or air-gapped). **All data stays in
the customer's environment** — no multi-tenant SaaS, no phone-home. Secure by default (auth, RBAC, TLS,
in-tenant AI). One command for a PoC; hardened Docker/Kubernetes for production with PostgreSQL persistence.

## Value
One open-source platform instead of a SIEM + an OT monitor + a SOAR + a compliance tool — strong across
the whole capability row, with a response layer safe enough to run next to a live process. That
combination is a category only RAT Flea Cortex occupies.

*Positioning statements here are RAT Flea Cortex's own assessment for evaluation, not a certified third-party benchmark.*

## Segmentation Assurance (v1.3)

RAT Flea Cortex's own approach to validating OT segmentation — not config-analysis alone. It
triangulates three planes: **Intent** (the approved design), **Permitted** (parsed
firewall/router/switch configs across 8 vendors — Palo Alto, Cisco ASA/IOS,
FortiGate, Juniper SRX, Check Point, Cisco Firepower, generic),
and **Observed** (live traffic from the engine). Every gap is a finding mapped to
IEC 62443 / NERC CIP-005 and traced to the exact rule, file and line — including the
output a config-only tool can't produce: *the firewall permitted the exact path the
attacker observably used, and it was never in the design.* Findings become OT-safe,
tiered remediations at the conduit (never a controller write), and **drift detection**
flags new permitted paths or new violations continuously.
