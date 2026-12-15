import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "guarddog" / "select_threshold.py"
spec = importlib.util.spec_from_file_location("select_threshold", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def _split(tmp_path, rows):
    path = tmp_path / "split.csv"
    lines = ["sample_id,ecosystem,label,date,cluster_id,split"]
    lines += [f"{sid},{eco},{label},2024-01-01,c{i},{split}"
              for i, (sid, eco, label, split) in enumerate(rows)]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _run(tmp_path, records):
    batch = tmp_path / "run" / "batches" / "batch-001"
    batch.mkdir(parents=True)
    lines = []
    for sid, eco, risk, status in records:
        lines.append(json.dumps({
            "sample_id": sid, "ecosystem": eco, "scanner_status": status,
            "risk_label": risk, "source_label": "malicious",
            "evidence": [{"code": "MALWARE SNIPPET"}]}))
    (batch / "predictions.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return tmp_path / "run"


def _fixture(tmp_path):
    split = _split(tmp_path, [
        ("npm:m1@1", "npm", "malicious", "val"),
        ("npm:m2@1", "npm", "malicious", "val"),
        ("npm:m3@1", "npm", "malicious", "val"),
        ("npm:b1@1", "npm", "benign", "val"),
        ("npm:b2@1", "npm", "benign", "val"),
        ("pypi:b3@1", "pypi", "benign", "val"),
        # Test and train rows must never influence the choice.
        ("npm:t1@1", "npm", "benign", "test"),
        ("npm:t2@1", "npm", "benign", "test"),
        ("npm:r1@1", "npm", "benign", "train"),
    ])
    run = _run(tmp_path, [
        ("npm:m1@1", "npm", "high_risk", "completed"),
        ("npm:m2@1", "npm", "suspicious", "completed"),
        ("npm:m3@1", "npm", None, "error"),
        ("npm:b1@1", "npm", "low", "completed"),
        ("npm:b2@1", "npm", "no_risks_detected", "completed"),
        ("pypi:b3@1", "pypi", None, "error"),
        ("npm:t1@1", "npm", "high_risk", "completed"),
        ("npm:t2@1", "npm", "high_risk", "completed"),
        ("npm:r1@1", "npm", "high_risk", "completed"),
    ])
    return run, split


def test_selects_max_f1_on_validation_only(tmp_path):
    run, split = _fixture(tmp_path)
    truth = module.load_split(split)
    assert set(truth) == {"npm:m1@1", "npm:m2@1", "npm:m3@1", "npm:b1@1", "npm:b2@1",
                          "pypi:b3@1"}
    outcomes = module.load_outcomes(run, truth)
    report, summary = module.build_report(truth, outcomes)
    rows = {r["threshold"]: r for r in summary["pooled"]}
    # >=low: TP=2, FN=1 (error), FP=1, TN=1; the benign scan error is not FP/TN.
    assert (rows["low"]["tp"], rows["low"]["fn"], rows["low"]["fp"], rows["low"]["tn"]) == (
        2, 1, 1, 1)
    assert rows["low"]["benign_unscanned"] == 1
    # >=suspicious: TP=2, FN=1, FP=0 -> best F1 (0.8).
    assert rows["suspicious"]["f1"] == pytest.approx(0.8)
    assert summary["selected"] == "risk_label>=suspicious"
    assert summary["scan_errors"] == 2
    assert "MALWARE SNIPPET" not in report


def test_missing_prediction_counts_as_miss(tmp_path):
    split = _split(tmp_path, [("npm:m1@1", "npm", "malicious", "val"),
                              ("npm:m2@1", "npm", "malicious", "val"),
                              ("npm:b1@1", "npm", "benign", "val")])
    run = _run(tmp_path, [("npm:m1@1", "npm", "high_risk", "completed"),
                          ("npm:b1@1", "npm", "no_risks_detected", "completed")])
    truth = module.load_split(split)
    _, summary = module.build_report(truth, module.load_outcomes(run, truth))
    high = next(r for r in summary["pooled"] if r["threshold"] == "high_risk")
    assert (high["tp"], high["fn"]) == (1, 1)
    assert summary["missing_predictions"] == 1


def test_tie_prefers_lower_fpr_then_stricter_rule():
    rows = [
        {"threshold": "low", "f1": 0.5, "fpr": 0.2},
        {"threshold": "suspicious", "f1": 0.5, "fpr": 0.1},
        {"threshold": "high_risk", "f1": 0.5, "fpr": 0.1},
    ]
    assert module.select(rows)["threshold"] == "high_risk"


def test_rejects_duplicate_and_unknown_label(tmp_path):
    dup = _split(tmp_path, [("npm:a@1", "npm", "benign", "val"),
                            ("npm:a@1", "npm", "benign", "val")])
    with pytest.raises(ValueError, match="duplicate"):
        module.load_split(dup)
    bad = _split(tmp_path, [("npm:a@1", "npm", "unknown", "val")])
    with pytest.raises(ValueError, match="unknown label"):
        module.load_split(bad)


def test_joins_split_and_run_id_spellings(tmp_path):
    # Split spells npm scopes as "@scope@name" and lowercases PyPI names.
    split = _split(tmp_path, [("npm:@acme@tool@1.0.0", "npm", "malicious", "val"),
                              ("pypi:my-pkg@2.0", "pypi", "benign", "val")])
    run = _run(tmp_path, [("npm:@acme/tool@1.0.0", "npm", "high_risk", "completed"),
                          ("pypi:My_Pkg@2.0", "pypi", "no_risks_detected", "completed")])
    truth = module.load_split(split)
    outcomes = module.load_outcomes(run, truth)
    assert len(outcomes) == 2
    _, summary = module.build_report(truth, outcomes)
    assert summary["missing_predictions"] == 0
    assert module.match_key("npm:@acme/tool@1.0.0") == module.match_key("npm:@acme@tool@1.0.0")
    assert module.match_key("npm:left-pad@1.3.0") == "npm:left-pad@1.3.0"
