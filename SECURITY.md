# Security Policy — NERVE Cortex™

> Proprietary. © 2026 Sudheer Kumar. All rights reserved.

## Secure by default
- **Authentication & RBAC** (API-key/bearer, 4 least-privilege roles) — enable with `NERVE_AUTH_ENABLED=true`.
- **TLS 1.2+** at the ingress; HSTS and security headers on every response; per-request IDs.
- **Hardened container:** non-root (uid 10001), read-only root filesystem, dropped capabilities, no
  privilege escalation, config mounted read-only, CPU/memory limits, readiness/liveness probes.
- **Network:** Kubernetes default-deny egress; OT collection is passive/read-only (NERVE-PS never
  transmits on the monitored segment); data-diode uplink supported for air-gapped sites.
- **Secrets** are referenced from environment / Kubernetes Secrets — never stored in the config tree.
- **Protected safety invariants** (`safety.controller_write`, `safety.max_autonomous_tier`) cannot be
  weakened by any update, human or AI.

See `docs/DATA_SECURITY.md` for the full data-handling model and `deploy/README.md` for hardened
deployment.

## Reporting a vulnerability
Report suspected vulnerabilities privately to the product owner (Sudheer Kumar). Please include affected
version/commit, reproduction steps, and impact. Do not open public issues for security reports. You will
receive acknowledgement and a remediation timeline. Coordinated disclosure is appreciated.

## Supported versions
The latest tagged release on `main` is supported. Fixes land on `main` first.

## Hardening checklist (deployment)
1. `NERVE_AUTH_ENABLED=true` and set per-role keys (`openssl rand -hex 24`).
2. Restrict `NERVE_CORS_ORIGINS` to the console origin.
3. Terminate TLS at the edge (Caddy/Ingress); enforce HTTPS.
4. Mount `config/` read-only; run the container non-root with dropped capabilities.
5. Apply the default-deny egress NetworkPolicy.
6. Keep OT collection passive-only.
7. Review the audit trail and confirm protected invariants are intact after any change.
