# Contributing to RAT Flea Cortex

Thanks for your interest in improving RAT Flea Cortex — the open-source OT/IIoT/IoT SIEM + SOAR.
Contributions of all kinds are welcome: detections, protocol coverage, parsers, bug fixes, docs, and tests.

By contributing, you agree that your contributions are licensed under the project's **Apache-2.0** license.

## Ground rules

- **Be safe-by-default.** This platform runs next to live industrial processes. Never weaken the safety
  invariants (the controller-write ban and the autonomy ceiling are enforced in code and protected by tests
  in `backend/tests/test_invariants.py`). PRs that relax them will not be merged.
- **No secrets, no real captures.** Do not commit credentials, customer data, or third-party PCAPs. Shipped
  telemetry is synthetic (`samples/`).
- **Config-first.** The engine is config-driven — a new detection is usually a change to `config/engine/`,
  not new code. Prefer declarative rules over bespoke logic.

## Getting started

```bash
git clone https://github.com/sudheerkumard/rat-flea-cortex
cd rat-flea-cortex/backend
pip install -r requirements.txt
python -m pytest -q        # all tests should pass before you start
uvicorn app.main:app --reload --port 8000
```

## Making a change

1. **Open an issue first** for anything non-trivial, so we can agree on the approach.
2. Create a branch: `git checkout -b feat/short-description`.
3. Make your change. Add or update tests under `backend/tests/`.
4. Run the suite: `python -m pytest -q` (must stay green).
5. Keep the diff focused; follow the existing code style (standard library first, minimal dependencies).
6. Update docs if behavior or config changed.
7. Open a PR using the template. Describe the motivation, the change, and how you tested it.

## What makes a good contribution

- **Detections / protocol coverage** — add rules to `config/engine/rules.yaml`, protocols to
  `config/engine/protocol_catalog.yaml`, or function codes to `protocols.yaml`. Include a test.
- **Parsers / field mappings** — extend `config/engine/field_map.yaml` + a case in
  `samples/validation/`.
- **Bug fixes** — include a regression test that fails before and passes after.
- **Docs** — clarity, accuracy, and examples are always welcome.

## Developer Certificate of Origin

We use the [DCO](https://developercertificate.org/). Sign off each commit:

```bash
git commit -s -m "feat: add Mitsubishi SLMP write detection"
```

## Code review

Maintainers review for correctness, safety, test coverage, and fit with the config-driven design. Expect a
first response within a few business days. Thank you for helping defend critical infrastructure.
