# Contributing — NERVE Cortex™ (proprietary)

> © 2026 Sudheer Kumar. All rights reserved. This is a **proprietary** repository; access and changes are
> restricted to authorized contributors. External contributions are not accepted without written
> agreement.

## Ground rules
- **Never weaken safety.** The protected invariants (`safety.controller_write`,
  `safety.max_autonomous_tier`) must remain intact; the schema enforces this and so must you.
- **Config is the source of truth.** Add detection/response/connectors/scenarios via `config/` and the
  validated update path — not by hard-coding in the engine.
- **Secrets never land in the repo.** API keys, TLS keys and DB passwords come from env / Kubernetes
  Secrets. `.env` is git-ignored.

## Developer setup
```bash
make install        # backend venv + deps
make run            # http://localhost:8000
make test           # pytest — keep it green (24 tests)
```
Validate config after any change: `cd backend && ./nervectl validate`.

## Tests
- `backend/tests/test_engine.py` — detection engine + config/LLM-update.
- `backend/tests/test_security.py` — auth + RBAC.
- `backend/tests/test_store.py` — persistence (memory + SQL).
Add tests with any change to the engine, security or storage.

## Commit & review
- Small, focused commits; describe the behavior change and any config/schema impact.
- Any change touching safety, auth or storage requires review by the product owner.

## Security issues
Do **not** open public issues. Follow [`SECURITY.md`](SECURITY.md).
