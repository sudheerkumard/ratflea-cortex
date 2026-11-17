# NERVE Cortex™ — Roadmap

> Proprietary and unpublished work of Sudheer Kumar; patent application in preparation. Indicative, not a commitment.

## Now (shipped — v1.10)
- **Two-tier protocol recognition catalog**: 812 recognized — 19 deep-DPI (function-code decode) + 326 identified by port/ethertype/signature + 467 device/vendor profiles; `GET /api/protocols`, counted the way the market's "1,000+" figures are, deep-DPI reported separately.
- **NERVE-PS native passive sensor** (GA): read-only SPAN/TAP + PCAP decode via a canonical OT wire decoder (`app.wire`), 19 protocols incl. VLAN-tagged GOOSE/SV/EtherCAT/PROFINET/POWERLINK; forwards NERVE telemetry to the collector (`/api/ingest/telemetry`); runnable CLI `sensor/nerve-ps`; air-gapped side-load supported.
- **Live STIX 2.x / TAXII 2.1 / MISP feed loaders** wired into the intel scheduler: push or fetch indicators, dedup-merge into runtime matching with actor attribution (`/api/intel/feeds/load`) — replaces the no-network default; air-gapped-safe.
- **Tiered persistence**: OpenSearch (or SQL) hot tier + immutable object-store cold tier (S3/MinIO or local), age/size rollover policy, read-through restore (`/api/store/archive`).
- Config-driven engine, 8 detection engines, 261 rules, 19 protocols, full ATT&CK-for-ICS universe, correlation + ICS kill chain + attack path.
- Agentic AI (autonomous investigation, predictive next-move, NLQ), OT-safe SOAR (tiers, simulate-before-act).
- 28-view console, coverage science, compliance (62443 / NERC CIP), CISO dashboard.
- Security: auth + 4-role RBAC, TLS, hardened containers, data-security docs.
- **Persistence tier**: memory / PostgreSQL / OpenSearch with audit trail.
- Deployment: hardened Docker + Caddy TLS, Kubernetes manifests, air-gapped build.
- **Expanded physics models** (config-driven rate/interlock/trip/flatline detection).
- **Third-party sensor adapters** (Nozomi / Claroty / Dragos / CEF / generic → native re-detection).
- **Threat-intel automation** (IoC enrichment, actor attribution, threat-informed coverage, feed scheduler).
- **Natural-language hunting** (NL→filter hunt + saved-hunt library).
- **Guided pilot onboarding** (checkable 5-step flow, `nervectl onboard`).
- **Compliance evidence exports** (mapped, SHA-256-manifested bundles: json/csv/html/md).
- **Ops hardening**: Prometheus `/metrics`, rate limiting, JSON logs, fail-fast production preflight.
- **Segmentation Assurance**: Intent × Permitted × Observed three-plane reconciliation; Palo Alto / Cisco ASA / FortiGate / Juniper SRX config parsers; rule→file→line path analysis; scheduled config collection.

## Next
- **SSO/OIDC + SCIM** for enterprise identity; per-tenant RBAC.
- NERVE-PS sensor fleet management (health, enrollment, config push) and hardware reference build.
- Original adversary intelligence (tracked-group profiles) to complement consumed STIX/TAXII/MISP feeds.

## Later
- Multi-site / **MSSP multi-tenancy** and regional collectors.
- Federated threat-informed detection engineering driven by the coverage score.
- Model governance console (in-tenant model registry, approvals, drift).
