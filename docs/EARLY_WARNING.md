<!--
  RAT Flea Cortex — Early Warning (OT Pre-Attack Intelligence)
  Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).
-->

# Early Warning — OT Pre-Attack Intelligence (Enterprise)

**What to fix _before_ it is weaponized against you.** Early Warning fuses signals the
platform already holds into a single ranked board, so an operator sees tomorrow's attack
on today's board.

## Why it leapfrogs the market

The 2026 frontier (Armis Centrix Early Warning, Claroty exposure, Nozomi) stops at
*"this CVE is being exploited."* Early Warning adds the two things only an OT-native,
**response-capable** platform can:

1. **OT-physics consequence** — not just "exploitable," but what happens to the *process*
   if it is weaponized on this specific asset (pressure excursion, lost safety function,
   uncommanded actuation).
2. **The pre-emptive OT-safe action** — a **simulate-first** mitigation (validated on the
   process digital-twin, hard-blocked from writing to a controller), not just a ticket.

## What it fuses

```
active-exploitation status (CISA KEV / STIX-TAXII + named ICS actors)
  × your asset inventory (vendor / product / Purdue level / exposure / KEV)
  × ATT&CK-for-ICS detection coverage (do we already catch the technique?)
  × sector campaign proximity
  × the process-physics / consequence model
      → ranked board + time-to-weaponization signal
```

Each board item carries: the matched asset, named actor + campaign, exploitation maturity
(`weaponized` / `public PoC` / `actor chatter`) → **time-to-weaponization** band, ATT&CK-ICS
technique + tactic, the **process consequence**, a **detection-ready / detection-gap** flag,
and the **pre-emptive OT-safe action** with its safety tier.

### Early-warning score

`score = maturity + asset-criticality + exposure + KEV + consequence-severity + detection-gap + sector-proximity`
(0–100), banded **Critical ≥ 80 · High ≥ 62 · Elevated ≥ 42 · Guarded**.

## Edition & API

Enterprise capability. The **Community** console lists it as a locked teaser (the top of the
upgrade funnel); the engine ships in the open-core build and goes live on the **Enterprise**
edition (`NERVE_EDITION=Enterprise`).

```
GET /api/earlywarning
  Community   → { "edition_locked": true, "feature": "early_warning", "value": [ … ] }
  Enterprise  → { "generated": true, "headline": {…}, "bands": {…}, "board": [ … ] }
```

Console view: **Hunt & detect → Early Warning**.

> The curated signals shipped in the open-core build are illustrative OT intelligence for
> the demo/showcase. In a real Enterprise deployment they are driven by the live **RAT Flea
> Labs** feed plus the customer's own **STIX/TAXII/MISP** ingest. Nothing in the engine
> contacts the network.

## Files

- `backend/app/earlywarning.py` — the fusion/scoring engine (`summary()`, `items()`).
- `backend/app/main.py` — `GET /api/earlywarning`, edition-gated.
- `backend/app/editions.py` — catalog entry `early_warning` (P0, Enterprise).
- `frontend/index.html` — the **Early Warning** console view + locked teaser.
- `backend/tests/test_earlywarning.py` — gating + engine behaviour.
