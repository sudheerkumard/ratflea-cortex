# NERVE Cortex™ — Roadmap

> Proprietary and unpublished work of Sudheer Kumar; patent application in preparation. Indicative, not a commitment.

## Now (shipped — v1.2)
- Config-driven engine, 6 detection engines, 62 rules, correlation + ICS kill chain + attack path.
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
- Native **NERVE-PS passive sensor** GA (phases in the sensor spec).
- **SSO/OIDC + SCIM** for enterprise identity; per-tenant RBAC.
- Persistence adapters hardened for scale (OpenSearch hot + object-store cold tiering).
- Live STIX/TAXII & MISP feed loaders wired into the intel scheduler (replace the no-network default).

## Later
- Multi-site / **MSSP multi-tenancy** and regional collectors.
- Federated threat-informed detection engineering driven by the coverage score.
- Model governance console (in-tenant model registry, approvals, drift).
