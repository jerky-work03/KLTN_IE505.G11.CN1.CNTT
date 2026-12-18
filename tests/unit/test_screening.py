"""Kiem tra chon nguong sang loc (du lieu gia)."""

import numpy as np
import pytest

from kltn.baselines.screening import choose_threshold, curve, screening_stats


def data():
    # 10 goi doc (diem 0,1..1,0), 10 goi lanh (diem 0,0..0,45)
    y = np.array([1] * 10 + [0] * 10)
    score = np.array([0.1 * i for i in range(1, 11)] + [0.05 * i for i in range(10)])
    eco = np.array(["npm", "pypi"] * 10)
    return y, score, eco


def test_choose_threshold_is_largest_meeting_target():
    y, score, eco = data()
    assert choose_threshold(y, score, 1.0) == pytest.approx(0.1)  # giu ca 10 goi doc
    assert choose_threshold(y, score, 0.9) == pytest.approx(0.2)  # cho bo sot 1 goi
    t = choose_threshold(y, score, 0.95)  # can 10 goi -> nhu 1,0
    assert t == pytest.approx(0.1)
    for tg in (0.5, 0.8, 0.95, 1.0):
        st = screening_stats(y, score, eco, choose_threshold(y, score, tg))
        assert st["recall"] >= tg


def test_screening_stats_counts_misses_by_ecosystem():
    y, score, eco = data()
    st = screening_stats(y, score, eco, 0.35)
    assert st["mal_missed"] == 3  # 0,1 0,2 0,3
    assert st["mal_missed_npm"] + st["mal_missed_pypi"] == 3
    assert st["benign_routed"] == 3  # 0,35 0,40 0,45
    assert st["routed"] == 7 + 3
    assert st["routed_frac"] == pytest.approx(0.5)


def test_curve_is_monotone():
    y, score, eco = data()
    rows = curve(y, score, eco, (0.8, 0.9, 1.0))
    ths = [r["threshold"] for r in rows]
    assert ths == sorted(ths, reverse=True)
    assert [r["routed"] for r in rows] == sorted(r["routed"] for r in rows)
