# RAT Flea Cortex — Capability Status

Honest, reviewable status of every headline capability. We distinguish four tiers so
nobody — customer, partner or auditor — has to guess what is real:

- **T1 — Implemented & tested** — in this repo, with automated tests you can run.
- **T2 — Implemented, not independently validated** — code exists and runs, but efficacy/scale is not yet proven by an independent lab or third party.
- **T3 — Planned or represented in the UI** — visible in the console or docs as direction; not wired to live data yet.
- **T4 — Commercial add-on** — ships only in the private Enterprise add-on; cannot be verified from this public repo.

Last updated: 2026-12-07.

## Collection

| Capability | Tier | Note |
|---|---|---|
| PCAP / PCAPNG decode, Scapy decode, normalized telemetry, collector forwarding | **T2** | Works; not yet validated at production packet rates on a live NIC. |
| **Continuous-capture pipeline** — streaming capture → per-packet decode → bounded queue (back-pressure) → batched forward; constant memory, forwards while capturing | **T2** | Built & tested (`app/pipeline.py`, `test_pipeline.py`): bounded-queue drop-oldest, batching, failure re-queue, live forwarder thread, streaming PCAP decode. Replaces the old buffer-everything-then-decode model. Live-NIC soak at rate pending. `--continuous` CLI flag. |
| **Disk store-and-forward** — durable spill on collector outage, ordered replay on recovery | **T2** | Built & tested (`app/spool.py`, `test_spool.py`): fsync durability, bounded disk (drop-oldest), FIFO, partial-progress no-dupes, survives restart. `--spool-dir` CLI flag. |
| mTLS uplink, signed config updates, fleet management, secure/measured boot, appliance HW | **T3** | In the NERVE-PS spec; **not** implemented. Separate product track (see `roadmap/ot-siem-gap-remediation.md`). |
| Protocol recognition catalog (812 recognized / 19 deep-DPI) | **T2** | Catalog + deep-DPI parsers real; deep-DPI depth varies by protocol and needs per-protocol validation. |
| **Passive asset intelligence** — device-type/role from protocol fingerprint, vendor from proprietary protocols + OUI, Purdue-level hint, confidence + evidence | **T2** | Built & tested (`app/assetintel.py`, `test_assetintel.py`): non-destructive enrichment, identification-coverage metric. Deepens the inventory with **no active probing**. Active safe-query discovery and decoder-level identity (EtherNet/IP ListIdentity etc.) are the next depth steps. |

## Detection

| Capability | Tier | Note |
|---|---|---|
| 8 engines, 261 rules, ATT&CK-for-ICS mapping | **T1** | Count is accurate (`len(schema.ENGINES)`, `len(data.RULES)`), enforced by `test_editions`/engine tests. |
| Detection **efficacy** (TP/FP rate, latency, coverage under load) | **T2→T1 in progress** | Measured by the validation harness (`backend/validation/`, `docs/DETECTION_VALIDATION.md`). Baseline exists; independent lab validation on real captures is the next milestone. |

## Threat intelligence

| Capability | Tier | Note |
|---|---|---|
| Curated open-source intel (CISA KEV, MITRE ATT&CK-ICS, vendor advisories), IoC matching, actor attribution, feed loaders (STIX/TAXII/MISP) | **T2** | Real; no original-research team claimed. |
| **Asset-aware advisory correlation** — turns open intel into risk specific to the customer's OWN discovered assets, ranked by criticality + exposure, with product vs same-vendor match confidence | **T2** | Built & tested (`intel.asset_advisories`, `test_intel_correlation.py`): word-boundary matching (no substring/CVE-year false positives), confirmed-vs-verify confidence. `/api/intel/advisories`. This is the honest TI differentiator — not a research lab, but *your* assets' risk, automatically. |
| Original OT threat research / adversary tracking (own lab) | **T3 / won't-build** | We deliberately do **not** claim this — incumbents (Nozomi Labs, Claroty Team82) do. We consume their public output. |

## SIEM / retained search / multi-tenancy

| Capability | Tier | Note |
|---|---|---|
| Retained, searchable event index (query grammar, severity/tenant aggregations) | **T1** | In-memory + OpenSearch backends, tested. |
| OpenSearch persistence (holds volume, survives restarts) | **T2** | Code + contract tests pass; live-cluster soak test pending in staging (not runnable in CI). |
| Tenant **isolation** — server-enforced scope, cross-tenant query refused (403), per-tenant authz on read/write, per-tenant purge, access audit | **T1** | Enforced in `siem.py` + `security.py` + `main.py`; API + unit tests (`test_siem.py`). |
| Storage-layer hard isolation — physical per-tenant OpenSearch indices (`ratflea-siem-<tenant>`), granted-index-only queries, index-drop erasure | **T2** | Built & tested (`test_siem.py`): routing, scoped search hits only granted indices, purge drops the index. Live-cluster soak pending. See `docs/TENANT_ISOLATION.md`. |
| Cluster hardening — encryption-at-rest, document/field-level security, per-tenant snapshots | **T3** | Operator-configured on the OpenSearch cluster; documented in `docs/TENANT_ISOLATION.md`. A hardened reference config is the next artifact. |

## Investigation & response

| Capability | Tier | Note |
|---|---|---|
| Investigation copilot | **T1 (deterministic)** | Evidence-grounded Q&A over the analysed result. **No external LLM calls** — runs identically in air-gapped prod. |
| Multi-agent investigation pipeline (Detection→Correlation→TI→Process-Safety→Investigation→Response-Orchestrator), flag-gated | **T2** | Built: deterministic pipeline + safety enforcement **tested** (`test_agents.py`); a hostile LLM cannot trigger a controller write. See `docs/AGENTIC_INVESTIGATION.md`. |
| LLM-assisted Investigation agent (optional local model) | **T2** | Implemented (`app.llm`, air-gapped by default). Runtime-agnostic (vLLM / NVIDIA NIM / TGI / llama.cpp / LocalAI / LM Studio / Ollama — OpenAI-compatible). **Integration contract tested live over HTTP** (`test_llm_integration.py`); model *quality* is the operator's to evaluate. |
| Deterministic safety enforcement outside the LLM (controller-write ban) | **T1** | `agents.SafetyPolicy` — blocks writes/program/firmware/actuation/SIS-disable regardless of LLM output; parametrised tests. |
| OT-safe response (simulate, tiers, controller-write ban enforced in code) | **T1** | Invariant enforced in code, tested. |

## Enterprise (open-core)

| Capability | Tier | Note |
|---|---|---|
| Edition framework + feature teasers | **T1** | In this repo (`editions.py`). |
| Early Warning, RBA, AI Segmentation, Exposure paths, Copilot personas | **T2** | Real engines, demoable under `NERVE_EDITION=Enterprise`; not independently validated. |
| Full GRC, central fleet management, private AI Copilot | **T4** | Private add-on — cannot be verified from this repo. Commercial claims must say so. |

## What this means for market claims

- Say **"8 engines, 261 detections"** — it is true. Do **not** say "261 proven detections" until the validation lab reports efficacy.
- Say **"deterministic investigation copilot, LLM/agentic layer on the roadmap"** — not "autonomous agentic AI".
- Say **"tenant isolation enforced in the application layer; storage-level hardening available for regulated MSSP deployments"** — accurate today.
- For NERVE-PS, sell the **collector that exists**, and position the hardened appliance as roadmap, not shipped.
