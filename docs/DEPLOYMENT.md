# RAT Flea Cortex — Deployment & Pilot Guide

> **Editions:** this guide details production/pilot deployment mechanics shared by both
> editions. For the canonical setup path and the Community-vs-Enterprise split (with the
> deployment-topology diagram) see **[GETTING_STARTED.md](GETTING_STARTED.md)**; for what
> Enterprise adds and how to enable it, **[ENTERPRISE.md](ENTERPRISE.md)**.

The POC runs as a single in-memory service. This document outlines the path from POC to a
scoped production pilot.

## Deployment models
| Model | For | Notes |
|---|---|---|
| **On-prem core (per site)** | Single plant, strict data residency | Core + collectors on site |
| **Regional core** | Multi-site operator | Sites send normalised events to a regional core |
| **SaaS core + on-site collectors** | Lower ops overhead | Collectors on site, analytics in cloud |
| **Sovereign (air-gapped)** | Defense, nuclear, regulated | On-prem core + local LLM, offline content bundles |

## Reference production stack
- **Collectors:** passive DPI at Purdue L1–2 (Zeek + ICS plugins or native sensor), Windows Event
  Forwarding, syslog, OT remote-access logs; connectors for Nozomi, Claroty, Dragos, Wazuh.
- **Bus:** Kafka or MQTT; optional one-way data diode for air-gapped egress.
- **Store:** ClickHouse or OpenSearch (hot/cold tiers); graph store for the entity/exposure graph.
- **Engine:** the detection engines in this repo, horizontally scaled; rules as versioned YAML
  (Sigma-compatible).
- **AI:** agent services behind the guardrails; local model option for air-gap.
- **SOAR:** Reflex action workers integrating firewalls, EDR, identity, OT remote access, ticketing.
- **Edge:** OIDC/OAuth2 auth, RBAC, multi-tenancy, TLS everywhere.

## Pilot plan (typical 30–45 days)
1. **Scope (week 1):** pick 1–2 sites and the sector pack; agree success criteria (POC_RUNBOOK §success).
2. **Connect (week 1–2):** deploy a collector or export 30 days of logs; load the asset inventory
   (import from OT-ASM or CMDB).
3. **Tune (week 2–3):** set engineering allow-lists, maintenance windows, safe envelopes and read
   baselines per site.
4. **Operate (week 3–5):** run the SOC on Cortex; measure MTTD/MTTR and incidents the previous
   stack split apart; exercise one Reflex Tier-2 action in a change window.
5. **Review:** compliance evidence pack (SOC 2 / IEC 62443 / NERC CIP) + executive report.

## Hardening checklist for a pilot
- [ ] Put the service behind an authenticating reverse proxy; enable OIDC + RBAC.
- [ ] Move state from in-memory to the event lake + graph store; set retention (NERC CIP/NIS2).
- [ ] Terminate TLS; restrict network exposure to the SOC VLAN.
- [ ] Wire SOAR actions to **test** integrations first; keep Tier 3 recommend-only.
- [ ] Turn on the audit trail export to the customer's GRC system.
- [ ] Validate all framework control mappings with the customer's assessor.

## Scaling notes
- Ingest scales with collectors + bus partitions; detection engines are stateless per shard.
- The entity-correlation window (72 h default) and baseline windows (14 days) are configurable.
- For MSSPs, deploy one core with per-tenant isolation and per-tenant safety policies.

## Restricted, proxied, or air-gapped networks (TLS inspection)
Customer OT networks often intercept TLS or block public PyPI. If the image build
fails with `CERTIFICATE_VERIFY_FAILED: self-signed certificate in certificate chain`,
pick one:

**A — Trust the proxy CA (cleanest).** Get the proxy's root CA (PEM) from IT and save it:
```
cp corp-root-ca.crt backend/certs/corp-ca.crt
docker compose build && docker compose up
```
The build installs it into the image trust store; pip and the service then verify normally.

**B — Internal mirror or skip-verify for named hosts (quick, for a demo).**
```
PIP_TRUSTED_HOST="pypi.org files.pythonhosted.org" docker compose build
# or an internal mirror:
PIP_INDEX_URL="https://nexus.corp/repository/pypi/simple" docker compose build
docker compose up
```

**C — Fully offline wheelhouse (true air gap).** On a connected host, pre-download deps,
ship them with the repo/tarball, then build with no network:
```
scripts/build_wheelhouse.sh          # populates backend/vendor/wheels
docker compose build                 # auto-detects wheelhouse, installs --no-index
```
Nothing else changes — the build picks the wheelhouse automatically when present.
