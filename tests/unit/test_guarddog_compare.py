import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "guarddog" / "compare_runs.py"
spec = importlib.util.spec_from_file_location("compare_runs", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def _rec(i, label, score, status="completed", sha="a" * 64):
    return {"sample_id": f"npm:p{i}@1", "sha256": sha, "scanner_status": status,
            "risk_label": label, "score": score, "evidence": [{"code": "MALWARE SNIPPET"}]}


def _write(root, records):
    batch = root / "batches" / "batch-001"
    batch.mkdir(parents=True)
    (batch / "predictions.jsonl").write_text(
        "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return root


def test_compare_counts_agreement_and_changes(tmp_path):
    old = _write(tmp_path / "old", [
        _rec(1, "high_risk", 9.0), _rec(2, "low", 2.0), _rec(3, "low", 2.0),
        _rec(4, None, None, "error"), _rec(5, "low", 1.0)])
    new = _write(tmp_path / "new", [
        _rec(1, "high_risk", 9.0), _rec(2, "suspicious", 4.0), _rec(3, "low", 2.0),
        _rec(4, None, None, "error"), _rec(6, "low", 1.0)])
    report = module.compare(module.load(old), module.load(new))
    assert "MALWARE SNIPPET" not in report
    assert "| in both | 4 |" in report
    assert "| only in old | 1 |" in report
    assert "| only in new | 1 |" in report
    assert "| both completed | 3 |" in report
    assert "| both error | 1 |" in report
    assert "| different label | 1 |" in report
    assert "| low | suspicious | 1 |" in report
    assert "npm:p2@1" in report


def test_sha_mismatch_is_reported(tmp_path):
    old = _write(tmp_path / "old", [_rec(1, "low", 1.0)])
    new = _write(tmp_path / "new", [_rec(1, "low", 1.0, sha="b" * 64)])
    report = module.compare(module.load(old), module.load(new))
    assert "| same sample_id, different sha256 | 1 |" in report
