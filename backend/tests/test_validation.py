# SPDX-License-Identifier: Apache-2.0
"""Detection-validation lab runs as a CI gate: no regressions, no benign FPs."""
from validation import lab


def test_lab_runs_and_reports():
    rep = lab.run()
    assert rep["positives"] >= 10 and rep["negatives"] >= 4
    assert rep["rules"] == 261 and rep["engines"] == 8
    assert "coverage_pct" in rep["attack_coverage"]


def test_no_false_positives_on_benign():
    rep = lab.run()
    assert rep["false_positive_rate"] == 0.0, \
        f"benign baselines raised {rep['spurious_alerts']} spurious alert(s)"


def test_all_malicious_scenarios_fire_at_label():
    rep = lab.run()
    failed = [c["id"] for c in rep["cases"] if c["kind"] == "malicious" and not c["pass"]]
    assert not failed, f"malicious scenarios below their label: {failed}"


def test_markdown_renders():
    assert "Detection validation report" in lab.to_markdown(lab.run())
