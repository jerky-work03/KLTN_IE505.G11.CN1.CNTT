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


def test_recheck_list_only_holds_packages_of_the_audit_sample():
    sample = {r["number"]: r["sample_id"] for r in audit.read_manifest("benign_audit_120.csv")}
    recheck = audit.read_manifest("benign_audit_recheck_39.csv")
    assert [r["number"] for r in recheck] == [str(n) for n in range(1, 40)]
    assert len({r["audit_number"] for r in recheck}) == 39
    assert all(sample[r["audit_number"]] == r["sample_id"] for r in recheck)
    assert Counter(r["group"] for r in recheck) == {"disputed": 9, "random": 30}


def test_recheck_list_in_the_repo_is_what_the_script_writes(tmp_path):
    out = tmp_path / "recheck.csv"
    assert audit.main(["--recheck-out", str(out)]) == 0
    # Text mode, because a Windows checkout may hold CRLF line endings.
    committed = (_ROOT / "data/manifests/benign_audit_recheck_39.csv").read_text(encoding="utf-8")
    assert out.read_text(encoding="utf-8") == committed


def test_recheck_keeps_every_disputed_package_and_ignores_the_input_order():
    sample = [{"number": str(n), "sample_id": f"npm:p{n}@1"} for n in range(1, 21)]
    chosen = audit.choose_recheck(sample, disputed=(7, 3), n_random=5)
    assert {r["audit_number"] for r in chosen if r["group"] == "disputed"} == {3, 7}
    assert len({r["audit_number"] for r in chosen}) == 7
    assert all(r["sample_id"] == f"npm:p{r['audit_number']}@1" for r in chosen)
    assert chosen == audit.choose_recheck(sample[::-1], disputed=(3, 7), n_random=5)
    with pytest.raises(ValueError, match="not in the sample"):
        audit.choose_recheck(sample, disputed=(99,), n_random=5)
