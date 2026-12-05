<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Sudheer Kumar
-->

# RAT Flea Cortex — Enterprise Edition

RAT Flea Cortex is **open-core**. The **Community Edition** (Apache-2.0) is the full
single-site platform and is free. The **Enterprise Edition** adds the capabilities that
large, multi-site and regulated operators need — on the **same install**, turned on by a
licence switch.

![RAT Flea Cortex editions (open-core)](img/editions-architecture.png)

> The Community console **lists every Enterprise feature (locked)** with a value teaser
> and a **Preview** button, so teams can see and demo the upgrade before buying. Nothing
> is reinstalled or migrated to move between editions.

---

## What Enterprise adds

### P0 — build-first

| Feature | What it does | API |
|---|---|---|
| **Continuous Compliance & GRC** | Always-on hashed evidence + audit-ready reports pre-mapped to **NERC CIP (incl. CIP-015-1), IEC 62443-3-3, NIS2, TSA, India CEA/CERT-In**; live posture scoring; config/PLC-logic drift; scheduled distribution with sign-off | `/api/grc`, `/api/grc/posture`, `/api/grc/evidence`, `/api/grc/drift`, `/api/grc/report` |
| **Central Multi-Site Management** | Enterprise→region→site hierarchy; asset-weighted risk roll-up; cross-site campaign correlation; HA/scale to 100k+ assets | `/api/fleet`, `/api/fleet/rollup` |
| **Private AI Copilot** | Tenant-grounded analyst; **air-gapped local-LLM** option; autonomous investigation with OT-safe guided remediation; per-tenant isolation + full audit | `/api/copilot`, `/api/copilot/ask` |

### P1

| Feature | What it does | API |
|---|---|---|
| **RAT Flea Labs Threat Intel** | Curated ICS adversary intel — named actors, TTP/IOC packs, vuln/KEV enrichment — on top of your STIX/TAXII/MISP ingest | `/api/enterprise/ti` |
| **SIEM / XDR Bridge** | Bi-directional connectors for Splunk, Microsoft Sentinel, Chronicle, QRadar, CrowdStrike; OCSF/ECS normalised | `/api/enterprise/siemxdr` |
| **Privileged Remote Access** | Identity-driven, VPN-less, time-boxed OT access with MFA and full session recording | `/api/enterprise/pra` |
| **Exposure & Attack Paths** | IT→OT attack-path analysis with business-risk prioritisation; powered by NERVE OT-ASM | `/api/enterprise/exposure` |

On the Community edition every endpoint above returns a **locked teaser** payload
(`edition_locked: true`) carrying the feature's value bullets — that is what the console
renders as the upsell. On Enterprise they return live data.

### Demo / showcase mode

The built-in **demo/showcase dataset** (the "Riverside Water & Power" scenario — populated assets,
detections, incidents and posture) is an **Enterprise capability**, meant for showing the product to
customers. It loads by default on the Enterprise edition; the **Community edition starts fresh** (empty
console, a real product you feed with your own telemetry). Control it with `NERVE_SEED_DEMO` (true/false)
to override the edition default. Launcher shortcut for a customer demo: `start.ps1 -Demo` / `start.sh --demo`.

---

## Deployment topology

![RAT Flea Cortex deployment topology](img/deployment-topology.png)

- **Community** — one self-contained node per site (API + engine + console + local
  store), air-gap capable.
- **Enterprise** — a central, highly-available management plane (clustered API +
  PostgreSQL + OpenSearch) over many sites, each with an edge collector; risk roll-up
  and cross-site correlation across the estate, with per-region data residency.

---

## How Enterprise is delivered (open-core)

This open-source repository contains the **Community** edition plus the edition
*framework* (`backend/app/editions.py`) and the locked **teasers** you see in the
console. It does **not** contain the Enterprise feature implementations.

The Enterprise modules (`grc`, `fleet`, `copilot`, `entp1`) ship as a **separate,
commercially-licensed private add-on — `ratflea-cortex-enterprise`** — provided to
licensed customers. The Community core imports them only if the add-on is installed;
without it, every Enterprise endpoint returns a locked teaser. This means the
Enterprise source is never published under Apache-2.0.

## Enabling Enterprise

```bash
# 1. install the licensed add-on (drops grc/fleet/copilot/entp1 into backend/app/)
#    — see the ratflea-cortex-enterprise package INSTALL.md

# 2. turn Enterprise on, then restart/reload
docker compose exec cortex python nervectl edition set Enterprise          # or NERVE_EDITION=Enterprise (compose / k8s)
NERVE_LICENSE_KEY=<your-key>               # commercial licence key
```

Verify:

```bash
docker compose exec cortex python nervectl edition show                     # edition: Enterprise
curl -s http://localhost:8000/api/editions  # is_enterprise: true
```

Reverting is `docker compose exec cortex python nervectl edition set Community` — the enterprise views simply re-lock;
no data is removed.

Full step-by-step setup for both editions is in
[`GETTING_STARTED.md`](GETTING_STARTED.md). The capability roadmap and competitive
rationale (P0/P1 priority, market analysis) live in the project doc
*Enterprise Edition Feature Plan 2026*.

---

## Edition model (how the gate works)

- Single source of truth: `backend/app/editions.py` (feature catalog + entitlements) —
  **public**, because it is the open-core boundary and the teaser/marketing copy.
- Edition resolves from `NERVE_EDITION` env → `product.edition` in
  `config/nerve.config.yaml` → defaults to `Community`.
- The core loads the Enterprise add-on with an optional import. If it is absent (this
  open-source build), `ENTERPRISE_INSTALLED` is `False` and every Enterprise route
  returns `editions.locked_payload(<key>)` — **flipping `NERVE_EDITION` cannot unlock a
  feature whose code is not installed.**
- When the add-on is installed and the edition is Enterprise, the real handler runs.
- `GET /api/editions` returns the full catalog with per-feature `locked` state — this is
  what powers the console's **Editions** page and the locked teasers.

---

<p align="center">
RAT Flea Cortex™ · Enterprise Edition · © 2026 Sudheer Kumar ·
<a href="https://nervesecu.co.in">RAT Flea Cyber</a>
</p>
