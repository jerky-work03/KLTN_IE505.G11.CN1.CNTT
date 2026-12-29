"""Kiem tra bang tong hop T50-T53 (du lieu gia)."""

import csv
import importlib.util
from pathlib import Path

import pytest

from kltn.evaluation.compare import load_exclusions
from kltn.evaluation.group_tables import category_table, method_table, ml_flags, routing_table


def truth():
    rows = {
        "npm:a@1": ("npm", "malicious"),
        "npm:b@1": ("npm", "malicious"),
        "npm:c@1": ("npm", "benign"),
        "npm:d@1": ("npm", "benign"),
        "pypi:e@1": ("pypi", "malicious"),
        "pypi:f@1": ("pypi", "benign"),
    }
    return {k: {"sample_id": k, "ecosystem": e, "label": lab} for k, (e, lab) in rows.items()}


SCORES = {"npm:a@1": 0.9, "npm:b@1": 0.05, "npm:c@1": 0.5, "npm:d@1": 0.01, "pypi:f@1": 0.02}


def test_method_table_counts_missing_malicious_as_miss():
    rows = method_table(truth(), {"ML": ml_flags(SCORES, 0.3)})
    all_ = rows[0]
    # pypi:e khong co diem -> bo sot; npm:c bi bao nham
    assert (all_["tp"], all_["fn"], all_["fp"], all_["tn"]) == (1, 2, 1, 2)
    assert [r["ecosystem"] for r in rows] == ["all", "npm", "pypi"]


def test_routing_table_routes_missing_scores_and_rescales():
    rows = routing_table(truth(), SCORES, 0.04, prevalences=(0.5, 0.01))
    all_ = rows[0]
    # gui: a (0,9), b (0,05), c (0,5), e (khong co diem -> gui LLM)
    assert all_["routed"] == 4 and all_["mal_kept"] == 3 and all_["benign_routed"] == 1
    assert all_["llm_call_reduction"] == pytest.approx(1 - 4 / 6)
    assert all_["reduction_at_0.01"] == pytest.approx(1 - (0.01 * 1.0 + 0.99 * (1 / 3)))


def test_category_table_by_ecosystem_and_type():
    cats = {
        "npm:a@1": "malicious_intent",
        "npm:b@1": "compromised_lib",
        "pypi:e@1": "malicious_intent",
    }
    rows = category_table(truth(), cats, {"ML": ml_flags(SCORES, 0.3)})
    got = {(r["ecosystem"], r["category"]): (r["n"], r["caught"]) for r in rows}
    assert got == {
        ("npm", "compromised_lib"): (1, 0),
        ("npm", "malicious_intent"): (1, 1),
        ("pypi", "malicious_intent"): (1, 0),
    }


def _split(tmp_path):
    path = tmp_path / "split.csv"
    path.write_text("sample_id,ecosystem,label,date,cluster_id,split\n" + "".join(
        f"{k},{v['ecosystem']},{v['label']},2026-01-01,{k},val\n" for k, v in truth().items()),
        encoding="utf-8")
    return path


def test_exclusion_list_must_name_benign_packages_once_with_a_reason(tmp_path):
    split, path = _split(tmp_path), tmp_path / "exclude.csv"
    path.write_text("sample_id,reason\nnpm:c@1,ly do\n", encoding="utf-8")
    assert load_exclusions(path, split) == {"npm:c@1": "ly do"}
    for rows in ("npm:zzz@1,x\n", "npm:a@1,x\n", "npm:c@1,\n", "npm:c@1,x\nnpm:c@1,x\n"):
        path.write_text("sample_id,reason\n" + rows, encoding="utf-8")
        with pytest.raises(ValueError, match="npm:"):
            load_exclusions(path, split)


def test_excluded_packages_leave_every_table(tmp_path):
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("tables", root / "scripts/group_tables.py")
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    scores = tmp_path / "scores.csv"
    scores.write_text("sample_id,score\n" + "".join(f"{k},{v}\n" for k, v in SCORES.items()),
                      encoding="utf-8")
    decision = tmp_path / "decision.json"
    decision.write_text('{"threshold": 0.04}', encoding="utf-8")
    exclude = tmp_path / "exclude.csv"
    exclude.write_text("sample_id,reason\nnpm:c@1,ly do\n", encoding="utf-8")
    argv = ["--split", str(_split(tmp_path)), "--ml-val-scores", str(scores), "--decision",
            str(decision), "--guarddog", str(tmp_path / "none"), "--guarddog-config",
            str(root / "configs/experiments/guarddog.toml"), "--index", str(tmp_path / "none"),
            "--out-dir", str(tmp_path)]

    def first_row(name):
        with (tmp_path / name).open(encoding="utf-8", newline="") as f:
            return next(csv.DictReader(f))

    assert script.main([*argv, "--tag", "full"]) == 0
    assert script.main([*argv, "--tag", "less", "--exclude", str(exclude)]) == 0
    full, less = first_row("full_methods.csv"), first_row("less_methods.csv")
    assert int(full["fp"]) + int(full["tn"]) == 3 and int(less["fp"]) + int(less["tn"]) == 2
    # The threshold still comes from the full validation set: excluding must not re-tune it.
    assert full["method"] == less["method"]
    assert (first_row("full_routing.csv")["n"], first_row("less_routing.csv")["n"]) == ("6", "5")
