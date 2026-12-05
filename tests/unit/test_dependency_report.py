import json
from hashlib import sha256

import pytest

from kltn.cli import main
from kltn.dependencies.report import report_dependencies

MANIFEST = (
    "sample_id,ecosystem,package,version,artifact_filename,sha256\n"
    f"pypi:known-demo@1.0,pypi,known-demo,1.0,demo.whl,{'a' * 64}\n"
    f"pypi:other@2.0,pypi,other,2.0,other.tar.gz,{'b' * 64}\n"
)


def run_report(tmp_path, capsys, declarations, predictions, manifest=MANIFEST):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(declarations, encoding="utf-8")
    manifest_path = tmp_path / "manifest.csv"
    manifest_path.write_bytes(manifest.encode("utf-8"))
    predictions_path = tmp_path / "predictions.jsonl"
    predictions_path.write_text(
        "\n".join(json.dumps({
            "method": "fixture", "run_id": "test", "manifest_sha256": sha256(manifest.encode()).hexdigest(),
            **item,
        }) for item in predictions),
        encoding="utf-8",
    )
    code = main([
        "report-dependencies", str(requirements),
        "--manifest", str(manifest_path), "--predictions", str(predictions_path),
    ])
    return code, json.loads(capsys.readouterr().out)


def test_malicious_prediction_has_exit_one_even_when_other_rows_are_incomplete(tmp_path, capsys):
    evidence = [{"path": "fixture.py", "line": 1, "reason": "Synthetic fixture verdict"}]
    prediction = {
        "sample_id": "pypi:known-demo@1.0", "status": "malicious", "label": "malicious",
        "method": "hybrid", "run_id": "fixture", "evidence": evidence,
        "manifest_sha256": sha256(MANIFEST.encode()).hexdigest(),
    }
    code, report = run_report(
        tmp_path, capsys, "Known_Demo==1.0\nknown-demo==1.0\nother==2.0\nrange>=1\n",
        [prediction],
    )
    assert code == 1
    assert report["status"] == "incomplete"
    rows = report["dependencies"]
    assert [row["status"] for row in rows] == [
        "malicious", "malicious", "inconclusive", "unsupported",
    ]
    assert rows[0]["artifact_filename"] == "demo.whl"
    assert rows[0]["sha256"] == "a" * 64
    assert rows[0]["prediction"]["evidence"] == evidence
    assert rows[0]["prediction"]["run_id"] == "fixture"
    assert rows[2]["reason"] == "missing_prediction"
    assert report["summary"]["unique_matched_samples"] == 2


@pytest.mark.parametrize(("declaration", "record", "code", "status", "reason"), [
    ("known-demo==1.0", {"status": "benign", "evidence": []}, 0, "benign", None),
    ("known-demo==1.0", {"status": "benign", "label": "malicious"}, 2, "error",
     "invalid_prediction"),
    ("known-demo==1.0", {"status": "benign", "manifest_sha256": "f" * 64}, 2, "error",
     "manifest_hash_mismatch"),
    ("known-demo==1.0", {"status": "benign", "manifest_sha256": None}, 2, "inconclusive",
     "unbound_prediction"),
    ("known-demo==1.0", {"status": "benign", "manifest_sha256": None, "artifact_sha256": "a" * 64},
     0, "benign", None),
    ("known-demo==1.0", {"status": "malicious", "artifact_sha256": "f" * 64}, 2, "error",
     "artifact_hash_mismatch"),
    ("known-demo==1.0", {"status": "benign", "package": "other"}, 2, "error",
     "artifact_identity_mismatch"),
    ("known-demo==1.0", {"status": "benign", "run_id": None}, 2, "error",
     "missing_run_provenance"),
    ("known-demo==1.0", {"status": "inconclusive"}, 2, "inconclusive", None),
    ("known-demo==9.0", {"status": "benign"}, 2, "inconclusive", "missing_artifact"),
])
def test_report_requires_a_valid_recorded_conclusion(
    tmp_path, capsys, declaration, record, code, status, reason,
):
    result, report = run_report(
        tmp_path, capsys, declaration + "\n", [{"sample_id": "pypi:known-demo@1.0", **record}],
    )
    assert result == code
    row, = report["dependencies"]
    assert row["status"] == status
    assert row.get("reason") == reason


def test_multiple_archives_for_same_identity_do_not_select_arbitrarily(tmp_path, capsys):
    manifest = MANIFEST + f"alternate,pypi,known-demo,1.0,alternate.tar.gz,{'c' * 64}\n"
    code, report = run_report(tmp_path, capsys, "known-demo==1.0\n", [], manifest)
    assert code == 2
    assert report["dependencies"][0]["reason"] == "ambiguous_artifact"


def test_duplicate_prediction_ids_are_rejected(tmp_path, capsys):
    row = {"sample_id": "pypi:known-demo@1.0", "status": "benign"}
    code, report = run_report(tmp_path, capsys, "known-demo==1.0\n", [row, row])
    assert code == 2
    assert report["status"] == "error"
    assert "duplicate" in report["reason"]


@pytest.mark.parametrize("value", ["Infinity", "1e400"])
def test_invalid_numbers_do_not_escape_into_json_report(value):
    with pytest.raises(ValueError, match="Invalid JSON"):
        report_dependencies([], MANIFEST.encode(), [
            '{"sample_id":"pypi:known-demo@1.0","score":' + value + "}",
        ])
