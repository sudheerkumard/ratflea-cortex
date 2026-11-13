# NERVE Cortex™ — Roadmap

> Proprietary. © 2026 Sudheer Kumar. All rights reserved. Indicative, not a commitment.

## Now (shipped — v1.1)
- Config-driven engine, 6 detection engines, 62 rules, correlation + ICS kill chain + attack path.
- Agentic AI (autonomous investigation, predictive next-move, NLQ), OT-safe SOAR (tiers, simulate-before-act).
- 28-view console, coverage science, compliance (62443 / NERC CIP), CISO dashboard.
- Security: auth + 4-role RBAC, TLS, hardened containers, data-security docs.
- **Persistence tier**: memory / PostgreSQL / OpenSearch with audit trail.
- Deployment: hardened Docker + Caddy TLS, Kubernetes manifests, air-gapped build.

## Next
- Native **NERVE-PS passive sensor** GA (phases in the sensor spec).
- **SSO/OIDC + SCIM** for enterprise identity; per-tenant RBAC.
- Persistence adapters hardened for scale (OpenSearch hot + object-store cold tiering).
- Real-time ingestion pipeline (streaming) and live `/api/store` event streaming to the console.
- Expanded **physics models** per sector (water, power, oil & gas, rail).

## Later
- Multi-site / **MSSP multi-tenancy** and regional collectors.
- Federated threat-informed detection engineering driven by the coverage score.
- Model governance console (in-tenant model registry, approvals, drift).
