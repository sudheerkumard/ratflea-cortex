# Security Policy

RAT Flea Cortex defends critical infrastructure, so we take security seriously — in the product and in this
project.

## Reporting a vulnerability

**Please do not open a public issue for security vulnerabilities.**

Report privately via GitHub's **"Report a vulnerability"** (Security → Advisories) on this repository, or
email the maintainer. Include:

- A description of the issue and its impact.
- Steps to reproduce (a minimal PoC helps).
- Affected version/commit and configuration.

We aim to acknowledge within **72 hours** and to provide a remediation timeline after triage. Please give us
a reasonable window to fix before any public disclosure. We will credit reporters who wish to be credited.

## Supported versions

The latest release on the default branch receives security fixes. Older versions are best-effort.

## Scope

In scope: authentication/authorization, the safety-invariant enforcement, config validation, the API, the
web GUI, and the ingestion/parsers.

Out of scope: issues requiring a compromised host or admin credentials; findings in third-party dependencies
(report those upstream, but tell us so we can bump versions); denial of service from obviously abusive input
volumes on a demo deployment.

## Hardening reminders for operators

- Set a strong `NERVE_JWT_SECRET` (≥32 bytes) and rotate the seeded demo passwords before exposing the GUI.
- Run behind TLS (`deploy/docker-compose.prod.yml` provisions it via Caddy).
- Keep `NERVE_AUTH_ENABLED=true` and `NERVE_DEMO_LOGIN=false` in production.
- The controller-write ban is enforced in code; do not patch it out.
