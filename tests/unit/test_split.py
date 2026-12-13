"""Kiem tra chia tap theo thoi gian va giu nguyen cum (du lieu gia)."""

import pytest

from kltn.data.split import (
    assign,
    assign_per_group,
    build_units,
    check_leakage,
    choose_cutoffs,
    choose_cutoffs_per_group,
    fractions,
)


def sample(sid, eco, label, date):
    return {"sample_id": sid, "ecosystem": eco, "label": label, "date": date}


def make_data():
    samples, clusters = [], {}
    for eco in ("npm", "pypi"):
        for label in ("malicious", "benign"):
            for i in range(100):
                day = f"2025-{1 + i // 10:02d}-{1 + i % 10:02d}"
                sid = f"{eco}:{label}{i}@1"
                samples.append(sample(sid, eco, label, day))
    # mot chien dich: 10 mau doc, ngay keo dai qua nhieu thang, cung mot cum
    for i in range(10):
        sid = f"npm:camp{i}@1"
        samples.append(sample(sid, "npm", "malicious", f"2025-0{1 + i % 9}-15"))
        clusters[sid] = "c_camp"
    return samples, clusters


def test_cluster_stays_together_and_follows_earliest_date():
    samples, clusters = make_data()
    units = build_units(samples, clusters)
    split = assign(units, "2025-07-01", "2025-09-01")
    camp = {split[f"npm:camp{i}@1"] for i in range(10)}
    assert camp == {"train"}  # ngay som nhat 2025-01-15 < moc val
    assert check_leakage(units, split, set()) == []


def test_auto_cutoffs_reach_target_ratio():
    samples, clusters = make_data()
    units = build_units(samples, clusters)
    val_start, test_start, _cost = choose_cutoffs(units, (0.6, 0.2, 0.2), min_units=5)
    split = assign(units, val_start, test_start)
    for g, fr in fractions(units, split).items():
        assert abs(fr["train"] - 0.6) < 0.08, (g, fr)
        assert abs(fr["test"] - 0.2) < 0.08, (g, fr)
    assert val_start < test_start


def test_leakage_checks_detect_problems():
    samples, clusters = make_data()
    units = build_units(samples, clusters)
    split = assign(units, "2025-04-01", "2025-08-01")
    split["npm:camp3@1"] = "test"  # pha vo cum
    errs = check_leakage(units, split, {"npm:malicious0@1"})
    assert any("nhieu split" in e for e in errs)
    assert any("bi loai" in e for e in errs)


def test_invalid_cutoffs_rejected():
    units = build_units([sample("npm:a@1", "npm", "benign", "2025-01-01")], {})
    with pytest.raises(ValueError):
        assign(units, "2025-06-01", "2025-01-01")


def test_per_group_cutoffs_handle_shifted_dates():
    # nhom pypi/malicious lech han ve qua khu (2023), cac nhom khac nam 2025
    samples, clusters = make_data()
    samples = [
        dict(s, date=s["date"].replace("2025", "2023"))
        if s["sample_id"].startswith("pypi:malicious")
        else s
        for s in samples
    ]
    units = build_units(samples, clusters)
    per = choose_cutoffs_per_group(units, (0.6, 0.2, 0.2), min_units=5)
    split = assign_per_group(units, {g: (v, t) for g, (v, t, _c) in per.items()})
    for g, fr in fractions(units, split).items():
        assert abs(fr["train"] - 0.6) < 0.08, (g, fr)
        assert abs(fr["val"] - 0.2) < 0.08, (g, fr)
    assert check_leakage(units, split, set(), per_group=True) == []
    assert per[("pypi", "malicious")][1] < per[("pypi", "benign")][0]
