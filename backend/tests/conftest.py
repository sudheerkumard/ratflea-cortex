# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Pytest configuration for the RAT Flea Cortex backend.

The demo/showcase dataset defaults by edition (Enterprise = on, Community = fresh).
The test suite runs as the Community edition *and* exercises detections against the
built-in demo data, so force the demo seed on explicitly here. This overrides only
the default — it does not change the edition, so the edition-gating tests
(test_editions.py) still see Community and assert the Enterprise features are locked.

Imported by pytest before any test module, so app.main computes SEED_DEMO with this set.
"""
import os

os.environ.setdefault("NERVE_SEED_DEMO", "true")
