import numpy as np
import pytest

from pypi_behaviour_audit.metrics import ppv, score, tpr_at_fpr, wilson


def test_ppv_matches_hand_calculation():
    assert ppv(0.9, 0.01, 0.5) == pytest.approx(0.9 / 0.91)
    assert ppv(1.0, 0.001, 0.001) == pytest.approx(0.5, abs=1e-3)


def test_wilson_contains_point_estimate():
    lo, hi = wilson(10, 1000)
    assert lo < 0.01 < hi
    assert wilson(0, 100)[0] == pytest.approx(0, abs=1e-12)


def test_tpr_at_fpr_respects_false_alarm_budget():
    benign = np.linspace(0, 1, 1000)
    malicious = np.array([0.995, 0.999, 0.5])
    assert tpr_at_fpr(benign, malicious, 0.01) == pytest.approx(2 / 3)


def test_score_counts():
    s = score([0, 0, 1, 1], [0.1, 0.6, 0.4, 0.9])
    assert (s["TP"], s["TN"], s["FP"], s["FN"]) == (1, 1, 1, 1)
    assert s["accuracy"] == 0.5
