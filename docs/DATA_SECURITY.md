# RAT Flea Cortex™ — Data Security & Privacy

> Community Edition · © 2026 Sudheer Kumar · Apache-2.0
> How RAT Flea Cortex handles data so a customer security team can approve deployment.

## 1. Core principle — data stays in the customer's environment
RAT Flea Cortex is deployed **inside the customer's environment** (on-prem, private cloud/region, or
air-gapped). It is **not** a multi-tenant SaaS and performs **no outbound telemetry, analytics, or
"phone-home"**. The vendor never receives customer data. Kubernetes deployments ship with a
**default-deny egress** NetworkPolicy, so nothing leaves the plant network unless the customer allows it.

## 2. Data inventory & classification
| Data class | Examples | Classification | Typical retention |
|---|---|---|---|
| OT telemetry / process variables | protocol values, setpoints, commands, flow metadata | Internal — minimal PII | 365 days hot (configurable) |
| Normalized events | one-schema events (OCSF/ECS-aligned) + enrichment | Internal | hot + cold archive |
| Security findings | alerts, incidents, correlation, exposure, coverage | Confidential | per compliance (NERC CIP / NIS2) |
| Asset inventory | device identity, vendor, firmware/EoL, Purdue level | Internal | current + history |
| Configuration | rules, playbooks, connectors, **safety invariants** | Restricted | versioned |
| Audit trail | hash-chained record of every change & action | Restricted | per compliance (immutable) |
| Secrets | API keys, TLS keys | Restricted | env / K8s Secret only |

**PII minimization:** OT data is process data by nature. Where user identity appears (e.g., engineering
workstation accounts in IT/OT correlation), it is minimized and may be tokenized; RAT Flea Cortex stores no
end-customer consumer PII.

## 3. Where and how data is stored
- **PoC / demo:** in-memory analysis state in the container (nothing persisted); reset on restart.
- **Production:** the **customer's own datastore** — a hot search tier (e.g., OpenSearch/ClickHouse) and
  a cold object-store archive, both inside the customer's environment and under the customer's keys.
- **Config & audit:** on the customer's encrypted volumes; config is mounted **read-only** into the
  running container.

## 4. Encryption
- **In transit:** TLS 1.2+ at the RAT Flea Cortex ingress (Caddy or K8s Ingress); internal service traffic within the
  cluster; NERVE-PS sensors uplink over **mTLS, outbound-only**, with **one-way data-diode support** for
  air-gapped sites. The monitored OT segment is **passive/read-only** — the sensor never transmits on it.
- **At rest:** AES-256 via the customer's volume/database/object-store encryption. RAT Flea Cortex does not roll its
  own crypto; it relies on the platform's vetted encryption.

## 5. Access control
- **Authentication:** API-key or bearer token (configurable; login is required by default on Docker runs, and off only in explicit demo mode).
- **RBAC — least privilege:** `viewer` (read) · `analyst` (+ ask/hunt) · `responder` (+ ingest/scenario/
  Tier 0–1 response) · `admin` (+ engine update/reload). Enforced on the API; mutating endpoints require
  the appropriate role.
- **Secrets:** never stored in config — referenced by environment variable or Kubernetes Secret.
- **Hardening:** security headers (`X-Content-Type-Options`, `X-Frame-Options`, HSTS, referrer policy),
  per-request IDs, non-root container (uid 10001), read-only root FS, dropped capabilities, no privilege
  escalation.
- **Enterprise identity:** SSO/OIDC + SCIM on the roadmap; today, front with the customer's API gateway/
  IdP for SSO and RAT Flea Cortex enforces role from the validated key.

## 6. AI data governance
- **In-tenant models:** the agentic AI runs within the customer's environment. Customer telemetry is
  **never sent out for training** or to an external model the customer cannot inspect.
- **Explainable & bounded:** every AI recommendation is explainable and auditable; the agent operates
  under the protected safety policy and **can never write to a controller**.
- **Model choice:** the LLM provider is configurable (local / self-hosted / approved API); no lock-in to a
  model the customer cannot replace.

## 7. Integrity & auditability
- **Tamper-evident audit:** every config change and response action is recorded in a hash-chained audit
  trail for the assessor.
- **Protected invariants:** `safety.controller_write` and `safety.max_autonomous_tier` cannot be weakened
  by any update — the schema rejects it, whether the change comes from a human, the CLI, or an AI.

## 8. Data residency & sovereignty
Deploy in any region/jurisdiction the customer chooses; data never leaves it. Retention is configurable
to meet NERC CIP, NIS2 and IEC 62443 evidence requirements.

## 9. Customer responsibilities (shared model)
RAT Flea Cortex provides the secure-by-default platform; the customer provides and controls: the environment and
its encryption keys, the datastore, the TLS certificates (or internal CA), identity/SSO, network
segmentation, and backup/DR of their volumes. The hardening checklist in `docs/PRODUCT_DOCUMENT.md §9`
should be completed at deployment.
