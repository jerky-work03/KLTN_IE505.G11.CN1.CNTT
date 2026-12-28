"""Kiem tra cach chon 120 goi kiem tra nhan (khong goi mang)."""

import importlib.util
from collections import Counter
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("audit", _ROOT / "scripts/select_label_audit.py")
audit = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(audit)


def _rows(n):
    return [{"sample_id": f"{e}:p{i}@1", "ecosystem": e, "package": f"p{i}", "version": "1"}
            for e in ("npm", "pypi") for i in range(n)]


def _downloads(ecosystem, package):
    return (500_000, 5_000, 5)[int(package[1:]) % 3]


def test_sample_is_balanced_and_independent_of_the_input_order():
    chosen = audit.choose(_rows(90), _downloads, per_group=4)
    assert set(Counter((r["ecosystem"], r["bucket"]) for r in chosen).values()) == {4}
    assert [r["number"] for r in chosen] == list(range(1, 25))
    assert chosen == audit.choose(_rows(90)[::-1], _downloads, per_group=4)
    with pytest.raises(ValueError, match="not enough"):
        audit.choose(_rows(6), _downloads, per_group=4)


def test_bucket_limits_match_the_sampler():
    assert [audit.bucket_of(n) for n in (100_000, 99_999, 1_000, 999, 0)] == [
        "popular", "medium", "medium", "small", "small"]


def test_every_benign_package_of_the_split_is_in_the_population():
    assert len(audit.benign_packages()) == 2999
