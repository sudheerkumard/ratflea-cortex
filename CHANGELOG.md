# Changelog — RAT Flea Cortex™

All notable changes to this product. Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).

## [2.2.0] — 2026-12-12
### Added — retained SIEM, multi-tenancy, sensor hardening, validated detection, agentic
- **Retained SIEM index** (`app/siem.py`): searchable, multi-tenant event/alert history with a real
  query grammar (`field=value`, `!=`, `~`, `>`, `last=24h`, tenant scope). Two backends behind one
  interface — in-memory (default) and **OpenSearch** (`OPENSEARCH_URL`) for real volume that survives
  restarts. Optional `opensearch` service in `docker-compose.yml` (profile `search`).
- **Tenant isolation — application *and* storage layer** (MSSP). Principal tenant grants
  (`NERVE_API_KEYS "key:role:tenants"`, JWT `tenants` claim); cross-tenant query refused (403);
  per-tenant authz on read/write; audited access; and **physical per-tenant OpenSearch indices**
  (`ratflea-siem-<tenant>`) with index-drop right-to-erasure. See `docs/TENANT_ISOLATION.md`.
- **NERVE-PS continuous-capture pipeline** (`app/pipeline.py`): streaming capture → per-packet decode →
  bounded queue (back-pressure) → batched forward; constant memory, forwards while capturing.
- **Disk store-and-forward** (`app/spool.py`): crash-safe (`fsync`), bounded, FIFO disk spool survives a
  collector outage and replays in order on recovery; survives sensor restart. `--continuous --spool-dir`.
- **Detection validation lab** (`backend/validation/`): measures detection rate, false-positive rate,
  latency, ATT&CK-for-ICS coverage against a labelled corpus; runs as a CI gate. See `docs/DETECTION_VALIDATION.md`.
- **Agentic investigation pipeline** (`app/agents.py`, flag-gated): 6 agents (Detection → Correlation →
  Threat-Intel → Process-Safety → Investigation → Response-Orchestrator) with the **controller-write ban
  enforced in code, outside the LLM**. Optional runtime-agnostic local LLM (`app/llm.py`: vLLM / NVIDIA
  NIM / TGI / llama.cpp / LocalAI / LM Studio / Ollama), air-gapped by default. Console view added.
- **Passive asset intelligence** (`app/assetintel.py`): device-type/role from protocol fingerprint,
  vendor from proprietary protocols + OUI, confidence + evidence; non-destructive; no active probing.
- **Asset-aware threat-intel correlation** (`intel.asset_advisories`, `/api/intel/advisories`): turns
  curated open intel (CISA KEV, ICS/vendor advisories) into risk on the customer's own discovered assets,
  ranked by criticality × exposure, with product-confirmed vs same-vendor confidence. Vulnerability view wired live.
### Changed / Fixed
- Console fonts are **self-contained** (no runtime Google Fonts fetch) — renders correctly air-gapped.
- Data & ingestion and SIEM-health console views show live retained-store metrics; search timestamps fixed.
- Corrected stale engine/rule counts (engine header now matches the real 8 engines / 261 rules).
- Reframed claims honestly: deterministic investigation copilot (LLM optional) rather than "autonomous
  agentic AI"; curated-open-source threat intel (no original-research-lab claim). See `docs/CAPABILITY_STATUS.md`.
- Test suite: **247 passing**.

## [2.1.1] — 2026-12-05
### Changed — open-core: Enterprise implementation moved to a private add-on
- The Enterprise modules (`grc`, `fleet`, `copilot`, `entp1`) and their tests are **removed
  from this open-source repository**. They now ship as a separate, commercially-licensed
  private add-on (`ratflea-cortex-enterprise`). The Apache-2.0 repo keeps the Community
  core, the edition framework (`editions.py`) and the locked **teasers** (the funnel).
- The core imports the add-on optionally (`ENTERPRISE_INSTALLED`). Without it, every
  Enterprise endpoint returns a locked teaser — flipping `NERVE_EDITION` cannot unlock a
  feature whose code isn't installed. This protects Enterprise IP from Apache-2.0 publication.
- Fixed branding: README/asset logos corrected from "RAT Flea DevSec" to "RAT Flea Cortex"
  (same flea icon and navy/mint palette).

## [2.1.0] — 2026-12-04
### Added — open-core Enterprise edition (P0 + P1) with in-console upsell
- **Edition gating framework** (`app/editions.py`): single source of truth for Community vs Enterprise
  entitlements. `GET /api/editions` returns the full feature catalog; Enterprise endpoints return a locked
  teaser payload on Community so the console can show what the upgrade unlocks. Resolves edition from
  `NERVE_EDITION` env or `product.edition`. New `nervectl edition show|set` commands.
- **P0 Enterprise modules**:
  - *Continuous Compliance & GRC* (`app/grc.py`, `/api/grc*`): posture scoring + continuous hashed evidence
    + config/PLC-logic drift + scheduled distribution, pre-mapped to NERC CIP (incl. **CIP-015-1**),
    IEC 62443-3-3, NIS2, TSA and **India CEA/CERT-In**.
  - *Central Multi-Site Management* (`app/fleet.py`, `/api/fleet*`): enterprise→region→site hierarchy,
    asset-weighted risk roll-up, cross-site campaign correlation, HA/scale status.
  - *Private AI Copilot* (`app/copilot.py`, `/api/copilot*`): tenant-grounded, air-gapped local-LLM analyst
    with autonomous investigation and OT-safe guided remediation.
- **P1 Enterprise modules** (`app/entp1.py`, `/api/enterprise/{feature}`): RAT Flea Labs threat intel,
  bi-directional SIEM/XDR bridge, privileged remote access, exposure & IT→OT attack paths.
- **Console**: new *Enterprise* nav section listing every add-on with a lock badge; locked teasers show the
  "what you get" value and CTA; an **Editions** compare page (Community vs Enterprise); a client-side
  **Preview** toggle to demo any unlocked view without an Enterprise backend.
- Tests: `tests/test_editions.py` (gating, catalog, posture). Full suite **172 passing**. Version → 2.1.0.

## [2.0.0] — 2026-12-04
### Changed — rebrand to RAT Flea Cortex + open-source Community Edition
- **Rebrand**: NERVE Cortex → **RAT Flea Cortex**, part of the RAT Flea product line (alongside RAT Flea
  DevSec). New flea logo mark and navy/mint brand across the login page and console; favicons and brand
  assets added under `frontend/assets/`. Infra identifiers (`nervectl`, `NERVE_*` env vars,
  `nerve.config.yaml`, the NERVE-PS sensor) kept for compatibility.
- **Open source**: relicensed from proprietary to **Apache-2.0** (`LICENSE` + `NOTICE`); SPDX headers on
  source files; proprietary/patent/confidential posture replaced with the Community Edition posture
  (`product.license: Apache-2.0`, `product.edition: Community`). Patent-strategy docs moved out of the
  public tree.
- **Community scaffolding**: rewritten `README.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`,
  `TRADEMARKS.md`, GitHub issue/PR templates, and a CI workflow (`.github/workflows/ci.yml`).
- No functional regression: full suite **165 passing**. Version → 2.0.0 (brand + license change).

## [1.11.0] — 2026-11-17
### Added — enterprise web-GUI login (JWT sessions, RBAC, OIDC SSO, demo access)
- **Authentication stack** (`backend/app/auth.py`): PBKDF2-HMAC-SHA256 password hashing (stdlib, no
  external crypto dep), signed **JWT** session tokens (PyJWT/HS256), per-account failed-attempt
  **lockout**, and a config/env **user store** (`config/engine/users.yaml`, hashed). Integrated into
  `security.principal` so a session JWT is accepted exactly like an API key — all existing RBAC holds.
- **Enterprise SSO** — optional **OpenID Connect** authorization-code flow (Entra ID, Okta, Keycloak…),
  config-driven and air-gap-safe (inert unless enabled); maps an IdP group claim to a RAT Flea Cortex role.
- **Auth API** — `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout`,
  `GET /api/auth/providers`, `POST /api/auth/demo`, `GET /api/auth/oidc/login` + `/callback`. SSE stream
  accepts `?access_token=` (EventSource can't set headers). All sign-ins audited.
- **Login web GUI** (`frontend/login.html`) — enterprise split-screen sign-in: local credentials, SSO
  button, one-click read-only demo. Served at `/login`; the console redirects there when auth is on and
  no session is present, attaches the Bearer token to every API call, and shows the signed-in user +
  sign-out. Standalone/demo build stays open and ungated.
- **CLI** — `nervectl user add|list|passwd|role|disable|enable|hash` for operator management.
- **Deploy** — `NERVE_JWT_SECRET` (required in prod), `NERVE_DEMO_LOGIN`, and `NERVE_OIDC_*` wired into
  `.env.example` + `deploy/docker-compose.prod.yml`. New guide: `docs/AUTHENTICATION.md` (6-step prod login).
- Seeded demo users (admin/analyst/responder/viewer) — **change before production**.
- Tests: full suite **165 passed** (+9). Version → 1.11.0.

## [1.10.0] — 2026-11-17
### Added — protocol recognition catalog (deep-DPI + identification tiers, 800+ recognized)
- **Two-tier protocol model** (`config/engine/protocol_catalog.yaml`, `backend/app/catalog.py`) — the
  way CPS vendors actually count "1,000+ protocols": **deep DPI** (19, full function-code decode to
  process variables) + **identification** (326 protocols/variants recognized & classified by
  port/ethertype/signature) + **467 device/vendor profiles** (fingerprintable product families).
  **Recognized total: 812** (protocols + variants + device profiles, counted as Nozomi/Dragos do —
  Nozomi's headline counts "protocols AND device profiles together"). Deep-DPI count reported
  separately and honestly. Every entry is a real protocol/variant/product family with a real port;
  data anchored to public sources (awesome-industrial-protocols, Wikipedia automation-protocols list,
  vendor protocol-support lists) — no fabricated entries.
- **Catalog access** — O(1) port/ethertype → protocol identification (`catalog.identify_port`,
  `identify_ethertype`), tiered `summary()`, `by_domain()`, `vendors()` (221 distinct vendors).
- **API** — `GET /api/protocols` (list + `tier`/`domain`/`q` filters), `GET /api/protocols/summary`
  (honest deep-DPI vs recognized split); `GET /api/version` now reports the tiered protocol counts.
- Domains covered: industrial, utility, building, process, semiconductor, medical, transport,
  automotive, maritime, avionics, rail, IIoT, wireless, and the IT/network protocols seen on OT.
- Tests: full suite **156 passed** (+9). Version → 1.10.0.

## [1.9.0] — 2026-11-17
### Added — NERVE-PS passive sensor GA · live STIX/TAXII/MISP feeds · hot+cold tiered storage
- **NERVE-PS native passive sensor (GA)** — read-only SPAN/TAP + PCAP decode via a canonical
  OT wire decoder (`backend/app/wire.py`) shared with the validation harness; sensor runtime
  (`backend/app/sensor.py`: `decode_packets`/`read_pcap`/`sniff_live`/`forward`) and runnable CLI
  `sensor/nerve-ps`. Forwards RAT Flea Cortex normalized telemetry to the collector
  (`POST /api/ingest/telemetry`), closing the sensor→engine→console loop; air-gapped side-load
  (`--out`) supported. `samples/validation/decode_pcap.py` now imports the shared decoder (single
  source of truth).
- **Live threat-intel feed loaders** — STIX 2.x, TAXII 2.1, and MISP parsing
  (`backend/app/feeds.py`) wired into the intel scheduler (`backend/app/intel.py`): push or fetch
  indicators, dedup-merge into runtime IoC matching with actor attribution; endpoints
  `POST /api/intel/feeds/load` and `GET /api/intel/feeds`. Air-gapped-safe (push content in);
  replaces the no-network default.
- **Tiered persistence** — `TieredStore` (`backend/app/store.py`): OpenSearch/SQL **hot** tier +
  immutable object-store **cold** tier (`ColdArchive`: S3/MinIO via boto3, or local object dir),
  gzip-compressed write-once run snapshots, age/size **rollover** policy, and read-through
  **restore**. Endpoints `GET /api/store/archive`, `POST /api/store/archive/restore`. Config
  `storage.backend: tiered` with `hot`/`cold`/`policy` blocks.
- **Market positioning** — `docs/MARKET_POSITIONING.md`: honest 2026 comparison against Dragos,
  Claroty, Nozomi, Microsoft Defender for IoT, Tenable OT, Armis, TXOne (strengths + real gaps).
- Docs/diagrams refreshed to v1.9.0 (whitepaper PDF rebuilt, roadmap + architecture diagrams,
  ROADMAP.md, guide). Tests: full suite **147 passed** (+23). Version → 1.9.0.

## [1.8.0] — 2026-11-17
### Added — real-PCAP decode-and-validate + new protocols/vendors + IP compliance
- **PCAP decode-and-validate harness** (`samples/validation/decode_pcap.py`,
  `run_pcap_validation.py`): decodes real OT captures (scapy; ports, L2 ethertypes,
  protocol offsets) into RAT Flea Cortex normalized telemetry and runs the engine. Validated
  against **57 real captures** (conduitscope, Apache-2.0) — **53 decoded, 171
  detections**, including the real **Industroyer2** IEC-104 breaker command
  (`CTX-104FC-46`, C_DC), S7 program-download, DNP3 cold-restart/operate and Modbus
  write/diagnostic classes; GOOSE heartbeats correctly stayed benign.
  `PCAP_VALIDATION_REPORT.md` records metadata only (no packets).
- **New protocols**: EtherCAT, Ethernet POWERLINK, GE-SRTP, Phoenix Contact PC WORX
  added to the function-code registry and field map (19 protocols).
- **Vendor packs**: Beckhoff (EtherCAT), B&R (POWERLINK), Phoenix Contact (PC WORX),
  WAGO (Modbus), GE (SRTP) — **261 rules**.
- **IP / policy compliance**: `TRADEMARKS.md` + `NOTICE` (nominative-use disclaimer),
  `samples/PROVENANCE.md` (all committed telemetry synthetic; external PCAP corpora
  referenced, not redistributed; per-source license findings), capture-inventory
  schema (`samples/validation/INVENTORY_SCHEMA.md`), and `.gitignore` excluding
  `*.pcap`/`*.pcapng`. Referenced from the README and whitepaper.
- Tests: full suite **124 passed**. Version → 1.8.0.

## [1.7.0] — 2026-11-16
### Added — real decoder/syslog field ingestion + parser-validation suite
- **Field-normalization layer** (`config/engine/field_map.yaml` + `engine` normalization):
  RAT Flea Cortex now ingests the field names **real OT decoders and syslog actually emit** —
  `function_code`, `start_address`, `register_count`, `transaction_id`, `rosctr`,
  `service`/`class`/`instance`, `object`, `command`/`device`/`points` — and resolves
  them (and protocol/function values) to the canonical schema. Wiring a parser is a
  config change, no code release.
- **BSD syslog parsing**: the engine accepts real `<pri>Mon DD HH:MM:SS HOST k=v` lines
  (e.g. `<132>…protocol=ModbusTCP function_code=06…event=UNAUTHORIZED_REGISTER_WRITE`)
  in addition to RAT Flea Cortex's native format; vendor event syslogs map to a function via
  `event_func`.
- **Parser-validation suite** (`samples/validation/`): per-protocol regression set in
  real decoder/syslog formats across Modbus, S7comm, EtherNet/IP CIP, IEC-61850 MMS,
  IEC-104, DNP3, MELSEC, OPC-UA, BACnet, PROFINET, FINS, with `expected.yaml` recording
  the expected normalization + detections. Enforced by `tests/test_field_mapping.py`.
- Registry: MELSEC/Omron decoder-name aliases (`batch_read`→`read_device`, …).
- `docs/TELEMETRY_SCHEMA.md` documents the alias table, syslog support, and where to get
  real PCAP corpora (Wireshark, ITI ICS-Security-Tools, NETRESEC 4SICS, conduitscope).
- Tests: `test_field_mapping.py` (4). Full suite **124 passed**.
- Version → 1.7.0.

## [1.6.0] — 2026-11-16
### Added — learned baselines + threshold calibration (trustworthy numbers)
- **Telemetry corpus** (`samples/`): a deterministic generator producing a ~15-min
  realistic normal-baseline window (all protocols, realistic cadences) and 11 labeled
  attack traces (scan, brute force, Schneider UMAS, recon→write, Siemens firmware→restart,
  IEC-104 breaker storm, SIS tamper, GOOSE spoof, OPC-UA method, CIP flood, DNP3 restart).
- **Baseline-learning + threshold-calibration pipeline** (`backend/app/baseline_learn.py`):
  learns `flows`, `asset_proto` and `control_flows` from a telemetry window and raises each
  windowed rule's `count` above the busiest normal window; emits a **noise report** of rules
  that fire on normal (tuning candidates). Baselines are **learned, not shipped** — the
  generated `baselines.yaml` is reproducible from telemetry.
  `nervectl baseline-learn <logs> [--apply]`; `POST /api/onboarding/baseline/learn`.
- **Canonical keying**: stateful engines key endpoints to stable asset names, so baselines
  match whether telemetry carries an IP or a name. New `novel_control` context flag suppresses
  known-good control flows (learned operator writes) while still catching novel ones.
- **Normalized telemetry schema** documented (`docs/TELEMETRY_SCHEMA.md`) — the field contract
  a real parser is wired against; `docs/BASELINING.md` documents the method.
- Proven loop (shipped corpus): the normal window drops from **28 → 2 alerts** (both a real
  exposed-HMI finding) after learning, while **all 11 attack traces still fire (56 detections)**.
- Console: embedded registry/baselines/rules re-synced; `novel_control` ported to the JS engine.
- Tests: `test_baseline_learn.py` (6) + engine updates. Full suite **120 passed**.
- Version → 1.6.0.

## [1.5.0] — 2026-11-16
### Added — robust engines + per-protocol/per-vendor depth (173 → 252 rules)
- **Function-code registry** (`config/engine/protocols.yaml`): 15 OT protocols with
  their function/service codes and a risk **class** (read/write/program/admin/safety/
  config/recon/diagnostic). The engine enriches every ICS event with `fcode`/`fname`/
  `fclass`, so a detection matches a class of operations and still names the exact code.
- **Three stateful engines, config-driven** (`engine._window`/`_sequence`/`_baseline`,
  schema `Window`/`Sequence`/`Baseline`):
  - **windowed thresholds** (`win:`) — scans, floods, brute force, enumeration;
  - **declarative sequences** (`seq:`) — ordered multi-stage chains sharing an entity
    within a window (generalizes the hard-coded correlation rules);
  - **first-seen baselines** (`baseline:`) — a flow/protocol absent from the learned-good
    baseline (`config/engine/baselines.yaml`).
- **Content (+79 → 252 rules):** function-class semantic rules; per-function-code precise
  rules (Modbus/DNP3/CIP/IEC-104); **vendor packs** (Siemens, Rockwell, Schneider, GE,
  Emerson, Honeywell, Yokogawa, ABB, Omron, Mitsubishi); windowed + sequence + baseline
  detections. Demo telemetry exercises the new engines live (scan, brute force, UMAS write,
  recon→write, first-seen).
- Console: embedded protocol registry + baselines; JS ports of the windowed/sequence/
  baseline engines and function-code enrichment, so the standalone demo mirrors the backend.
- Tests: registry, windowed, sequence, baseline, vendor, semantic-class suites. Full suite
  **114 passed**.
- Version → 1.5.0.

## [1.4.0] — 2026-11-16
### Added — production detection content pack + config-driven matcher (62 → 173 rules)
- **Config-driven matcher** (`engine._when_match`): a rule may now carry a declarative
  `when:` block (source + field predicates + context flags) and a `det:` template,
  evaluated generically by the engine. **Adding a detection is a config change — no
  code release** (the platform's headline claim, now literally true). Schema gains
  `When`/`Predicate` models; 111 of the shipped rules are declarative.
- **173 detections** across **8 engines** (adds **Intel** — IoC/signature match — and
  **Identity** — OT identity & access misuse — to Protocol/Physics/Baseline/Boundary/
  Sequence/IIoT-IoT). Coverage spans every major OT protocol (Modbus, DNP3, IEC-104,
  IEC-61850 MMS/GOOSE/SV, OPC-UA, EtherNet/IP CIP, S7comm, PROFINET, BACnet, FINS,
  MELSEC, HART-IP) and sector (power, water, oil & gas, manufacturing, building
  automation, rail, pharma/chemical, maritime), plus an OT-endpoint/host family.
- **Full ATT&CK-for-ICS coverage:** `data.TECH` expanded from 33 to the complete
  **81-technique** matrix (all 12 tactics); **≥1 detection maps to every technique**
  (coverage reflects telemetry reaching the platform, not a guarantee of every variant).
- Console: embedded catalog + TECH universe regenerated from the backend; JS declarative
  matcher mirrors the engine; Detections view groups all 8 engines; demo telemetry
  exercises ~19 new-pack rules live. Diagrams and docs updated (8 engines / 173 rules).
- Tests: engine matcher + coverage + content-pack suites. Full suite **107 passed**.
- Version → 1.4.0.

## [1.3.1] — 2026-11-16
### Added — Segmentation Assurance Phase 4 (completes the epic)
- **Two more config parsers:** **Check Point** (R80+ Management-API JSON export —
  address objects + ordered rulebase) and **Cisco Firepower / FTD**
  (`show access-control-config` text). Eight vendor parsers now:
  Palo Alto · Cisco ASA · Cisco IOS · FortiGate · Juniper SRX · Check Point ·
  Cisco Firepower · generic JSON.
- **Shadowed-rule auto-cleanup:** rule-hygiene findings become safe, tier-0
  removal suggestions that **name the exact covering rule** (file:line) for a
  shadow, or flag a dead rule — the only fixes RAT Flea Cortex marks fully autonomous.
  Shadow detection is now correctly scoped to a single device's ordered policy.
  `GET /api/segmentation/cleanup`.
- **Live incident-timeline wiring:** active violations (observed-not-intended,
  drift, isolated-zone exposure) are emitted as ATT&CK-for-ICS timeline events
  (`T0886`) and **published onto the same live SSE event stream** as every other
  RAT Flea Cortex detection — carrying evidence and the permitting rule with them.
  `GET /api/segmentation/timeline`; published at startup and on each collection.
- Console **Segmentation assurance** view gains an *On the live incident timeline*
  panel and a *Safe auto-cleanup* panel; `nervectl segmentation` prints both.
- Tests: `test_segmentation.py` now 28 (9 new for Phase 4). Full suite 103 passed.
- Version → 1.3.1.

## [1.3.0] — 2026-11-16
### Added — Segmentation Assurance (RAT Flea Cortex's own concept, not config-only)
- **Three-plane reconciliation** (`backend/app/segmentation.py`,
  `config/segmentation/`): Intent (approved design) × Permitted (parsed device
  configs) × Observed (live engine traffic). Every gap is a severity-ranked
  finding mapped to IEC 62443 / NERC CIP-005 — including the output a config-only
  validator cannot produce: the firewall permitted the exact path the attacker
  observably used, and it was never in the design.
- **Config parsers:** Palo Alto, Cisco ASA, FortiGate, Juniper SRX, generic JSON
  — each rule carries file + line for traceability.
- **Path analysis (Phase 2):** `GET /api/segmentation/path` traces a src→dst
  permitted path back to the exact rule, file and line, inside the three-plane model.
- **Scheduled config collection (Phase 2):** air-gapped-safe collector that
  re-assesses automatically; `GET /api/segmentation/collector`, `POST .../collect`.
- **Phase 3 — active & continuous:** OT-safe tiered **remediations** (boundary
  actions at the conduit, never a controller write; `touches_process:false`) via
  `GET /api/segmentation/remediations`; **segmentation drift** vs a baseline via
  `GET /api/segmentation/drift` + `POST .../baseline`; **rule hygiene** (shadowed/
  redundant rules); **Cisco IOS** parser (wildcard masks). Console gains a
  recommended-fixes panel and a live path-trace input.
- Surfaces: `/api/segmentation/*`, `nervectl segmentation`, and a new console
  **Segmentation assurance** view (live-wired with an embedded demo fallback).
- `docs/SEGMENTATION.md`. Tests: `test_segmentation.py` (15). Full suite 90 passed.
- Version → 1.3.0.

## [1.2.0] — 2026-11-16
### Added — roadmap "Next" delivered, production hardening
- **Physics / process-aware engine** (`backend/app/physics.py`, `config/engine/physics.yaml`):
  config-driven rate-of-change, cross-tag interlock, safety-trip-tamper and flatline/loss-of-view
  detections (implements CTX-F-02/03/06/08). Add or tune a model = config change, no code release.
- **Third-party sensor adapters** (`backend/app/adapters.py`): normalize Nozomi / Claroty / Dragos /
  CEF / generic sensor alerts into RAT Flea Cortex telemetry for native re-detection. `POST /api/ingest/adapter`.
- **Threat-intel automation** (`backend/app/intel.py`, `config/intel/indicators.yaml`): IoC matching +
  auto-enrichment, actor attribution by ATT&CK-for-ICS technique, threat-informed coverage score, feed
  scheduler (CISA KEV / ATT&CK ICS / MISP / Dragos WorldView; air-gapped-safe). `/api/intel*`.
- **Natural-language hunting** (`backend/app/hunt.py`): NL→structured-filter hunt over the live
  analysis, prebuilt + saved hunt library. `/api/hunt*`.
- **Guided pilot onboarding** (`backend/app/onboarding.py`): five-step checkable sequence with
  readiness %, sensor registry. `/api/onboarding/*`, `nervectl check`, `nervectl onboard`.
- **Compliance evidence exports** (`backend/app/compliance_export.py`): mapped, SHA-256-manifested
  evidence bundles (json/csv/html/md) linking controls to the detections that evidence them.
  `/api/compliance/export`, `nervectl export-compliance`.
- **Ops hardening** (`backend/app/ops.py`): Prometheus `/metrics` (dependency-free), `/api/version`,
  per-IP rate limiting, optional JSON logging, and a fail-fast production preflight (`NERVE_ENV`,
  `NERVE_STRICT`).
- Tests: physics, adapters, intel+hunt, onboarding+compliance, ops suites — **73 total passing**.

### Changed
- Removed the "©" / "All rights reserved" / "patent-pending" wording across code and config headers
  (no registration granted yet → "Proprietary and unpublished work; ").
- Version → 1.2.0.

## [1.1.0] — 2026-11-13
### Added
- **Persistence tier** (`backend/app/store.py`): pluggable memory / SQL (PostgreSQL via SQLAlchemy,
  SQLite for dev) / OpenSearch backends; analysis snapshots + append-only audit trail; `/api/store/*`
  query endpoints; graceful fallback to memory.
- **Production security**: API-key/bearer auth + 4-role RBAC, configurable CORS, security headers,
  request IDs, `/api/ready` probe; `security:` config block.
- **Deployment**: hardened `deploy/docker-compose.prod.yml` (TLS via Caddy + PostgreSQL), Kubernetes
  manifests (`deploy/kubernetes/`), air-gapped build path.
- **Natural-language query (NLQ)** in the console Search view.
- **Enterprise docs**: PRODUCT_DOCUMENT, PRODUCT_OVERVIEW, DATA_SECURITY, STORAGE, SECURITY, ROADMAP,
  CHANGELOG, CONTRIBUTING, docs index, and the end-to-end architecture diagram (`docs/img/`).
- Tests: auth/RBAC and persistence suites (24 total passing).

### Changed
- CORS is now config-driven (no longer `*` when auth is enabled). Version → 1.1.0.

## [1.0.0] — 2026-10
- Initial product build: config-driven engine, console (28 views), agentic AI, OT-safe SOAR,
  compliance, plugin marketplace, passive-sensor spec, demo scenarios.
