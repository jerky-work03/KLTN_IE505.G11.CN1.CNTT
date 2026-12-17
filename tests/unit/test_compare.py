"""Kiem tra so sanh ML voi GuardDog tren du lieu gia."""

import csv
import json

import pytest

from kltn.evaluation.compare import (
    evaluate,
    load_guarddog,
    load_ml,
    load_truth,
    match_key,
    mcnemar,
    overlap,
)


def write(tmp_path):
    split = tmp_path / "split.csv"
    rows = [
        ("npm:@sc@pkg@1.0.0", "npm", "malicious", "val"),
        ("npm:a@1", "npm", "malicious", "val"),
        ("npm:b@1", "npm", "benign", "val"),
        ("pypi:my_pkg@2.0", "pypi", "malicious", "val"),
        ("pypi:c@1", "pypi", "benign", "val"),
        ("pypi:secret@1", "pypi", "malicious", "test"),
    ]
    with split.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["sample_id", "ecosystem", "label", "date", "cluster_id", "split"])
        for sid, eco, label, part in rows:
            w.writerow([sid, eco, label, "2025-01-01", "c-" + sid, part])
    ml = tmp_path / "predictions_ml_xgb.jsonl"
    ml.write_text(
        "\n".join(
            json.dumps({"sample_id": s, "status": st})
            for s, st in [
                ("npm:@sc@pkg@1.0.0", "malicious"),
                ("npm:a@1", "benign"),
                ("npm:b@1", "malicious"),
                ("pypi:my_pkg@2.0", "malicious"),
                ("pypi:c@1", "benign"),
            ]
        )
        + "\n"
    )
    gd = tmp_path / "run" / "batches" / "batch-001"
    gd.mkdir(parents=True)
    recs = [
        ("npm:@sc/pkg@1.0.0", "npm", "completed", "high_risk"),
        ("npm:a@1", "npm", "completed", "suspicious"),
        ("npm:b@1", "npm", "completed", "low"),
        ("pypi:My.Pkg@2.0", "pypi", "error", None),  # quet loi -> bo sot
        ("pypi:c@1", "pypi", "completed", "no_risks_detected"),
        ("pypi:secret@1", "pypi", "completed", "high_risk"),
    ]
    (gd / "predictions.jsonl").write_text(
        "\n".join(
            json.dumps({"sample_id": s, "ecosystem": e, "scanner_status": st, "risk_label": r})
            for s, e, st, r in recs
        )
        + "\n"
    )
    return split, ml, tmp_path / "run"


def test_match_key_joins_two_spellings():
    assert match_key("npm:@sc@pkg@1.0.0") == match_key("npm:@sc/pkg@1.0.0")
    assert match_key("pypi:my_pkg@2.0") == match_key("pypi:My.Pkg@2.0")
    assert match_key("npm:plain@1") == "npm:plain@1"


def test_compare_counts_errors_as_misses_and_skips_test(tmp_path):
    split, ml_path, run = write(tmp_path)
    truth = load_truth(split, "val")
    assert len(truth) == 5  # dong test khong duoc doc
    ml = load_ml(ml_path, truth)
    gd = load_guarddog(run, truth, "suspicious")
    m = evaluate(truth, gd)
    assert (m["tp"], m["fn"], m["fp"], m["tn"]) == (2, 1, 0, 2)  # pypi quet loi = bo sot
    e = evaluate(truth, ml)
    assert (e["tp"], e["fn"], e["fp"], e["tn"]) == (2, 1, 1, 1)
    assert overlap(truth, ml, gd, "malicious") == {
        "both": 1,
        "only_a": 1,
        "only_b": 1,
        "neither": 0,
    }
    t = mcnemar(truth, ml, gd)
    assert (t["a_correct_b_wrong"], t["b_correct_a_wrong"]) == (0, 2)  # mau loi bi bo qua


def test_mcnemar_p_value():
    truth = {str(i): {"label": "malicious"} for i in range(10)}
    a = {str(i): True for i in range(10)}
    b = {str(i): False for i in range(10)}
    assert mcnemar(truth, a, b)["p_value"] == pytest.approx(2 / 1024)


def test_bad_rule_rejected(tmp_path):
    split, _, run = write(tmp_path)
    with pytest.raises(ValueError):
        load_guarddog(run, load_truth(split), "high")
