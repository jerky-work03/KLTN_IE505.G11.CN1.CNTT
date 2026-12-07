import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "guarddog" / "exploratory_thresholds.py"
spec = importlib.util.spec_from_file_location("exploratory_thresholds", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def _record(i, eco, group, source, label, status="completed", error=None):
    return {"index": i, "sample_id": f"{eco}:p{i}@1", "ecosystem": eco, "package": f"p{i}",
            "version": "1", "sha256": "0" * 64, "run_id": "r", "group": group,
            "source_label": source, "scanner_status": status, "risk_label": label,
            "error": error, "evidence": [{"code": "MALWARE SNIPPET"}]}


def _write(tmp_path, records):
    batch = tmp_path / "batches" / "batch-001"
    batch.mkdir(parents=True)
    (batch / "predictions.jsonl").write_text(
        "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


def test_report_counts_errors_as_misses_and_hides_evidence(tmp_path):
    records = [
        _record(1, "npm", "mal", "malicious", "high_risk"),
        _record(2, "npm", "mal", "malicious", "low"),
        _record(3, "npm", "mal", "malicious", None, "error",
                {"type": "LimitError", "message": "member exceeds 32 MiB limit"}),
        _record(4, "npm", "ben", "unknown", "suspicious"),
        _record(5, "npm", "ben", "unknown", "no_risks_detected"),
    ]
    _write(tmp_path, records)
    report = module.build_report(module.load_records(tmp_path))
    assert "MALWARE SNIPPET" not in report
    assert "LimitError: member exceeds 32 MiB limit" in report
    # >= high_risk: TP=1, FN=2 (one low, one error), FP=0
    assert "| npm | risk_label>=high_risk | 3 | 1 | 2 | 2 | 0 | 2 |" in report
    # >= low: TP=2, FN=1, FP=1
    assert "| npm | risk_label>=low | 3 | 2 | 1 | 2 | 1 | 1 |" in report


def test_duplicate_sample_is_rejected(tmp_path):
    _write(tmp_path, [_record(1, "npm", "mal", "malicious", "low"),
                      _record(1, "npm", "mal", "malicious", "low")])
    try:
        module.load_records(tmp_path)
    except ValueError as exc:
        assert "duplicate" in str(exc)
    else:
        raise AssertionError("expected ValueError")
