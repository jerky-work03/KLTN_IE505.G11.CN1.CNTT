"""GuardDog adapter, batch driver and manifest fetch: synthetic data only, no real samples,
no Docker and no network."""

import csv
import hashlib
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

from kltn.baselines.guarddog import (
    DecisionRule,
    export_predictions,
    read_run_records,
    to_prediction,
)

ROOT = Path(__file__).resolve().parents[2]


def record(index, risk_label="high_risk", scanner_status="completed", **extra):
    return {
        "index": index, "batch": 1, "sample_id": f"npm:demo-{index}@1.0.0", "ecosystem": "npm",
        "package": f"demo-{index}", "version": "1.0.0", "sha256": "A" * 64, "group": "g",
        "source_label": "malicious", "method": "guarddog", "method_version": "3.2.0",
        "run_id": "run-x", "scanner_status": scanner_status, "status": "inconclusive",
        "label": None, "score": 5.0, "risk_label": risk_label,
        "evidence": [{"rule": "threat-x", "location": "a.js:1"}, "not-a-dict"],
        "error": None, "latency_ms": 10, **extra,
    }


def write_run(run_dir, records):
    path = run_dir / "batches" / "batch-001" / "predictions.jsonl"
    path.parent.mkdir(parents=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def test_no_rule_keeps_completed_scans_inconclusive():
    prediction = to_prediction(record(1))
    assert prediction["status"] == "inconclusive"
    assert prediction["label"] is None
    assert prediction["reason"] == "decision_rule_unselected"
    assert prediction["artifact_sha256"] == "a" * 64
    assert prediction["evidence"] == [{"rule": "threat-x", "location": "a.js:1"}]


@pytest.mark.parametrize(("risk_label", "threshold", "expected"), [
    ("high_risk", "high_risk", "malicious"),
    ("suspicious", "high_risk", "benign"),
    ("suspicious", "suspicious", "malicious"),
    ("low", "suspicious", "benign"),
    ("low", "low", "malicious"),
    ("no_risks_detected", "low", "benign"),
])
def test_rule_thresholds(risk_label, threshold, expected):
    prediction = to_prediction(record(1, risk_label=risk_label), DecisionRule(threshold))
    assert prediction["status"] == expected
    assert prediction["label"] == expected
    assert prediction["decision_rule"] == f"risk_label>={threshold}"


def test_scan_error_is_never_benign():
    failed = record(1, risk_label=None, scanner_status="error", error={"type": "timeout"})
    prediction = to_prediction(failed, DecisionRule("high_risk"))
    assert prediction["status"] == "error"
    assert prediction["label"] is None


def test_unknown_risk_label_is_inconclusive():
    prediction = to_prediction(record(1, risk_label="weird"), DecisionRule("high_risk"))
    assert prediction["status"] == "inconclusive"
    assert prediction["reason"] == "unknown_risk_label"


def test_source_label_does_not_change_prediction():
    a = to_prediction(record(1, source_label="malicious"), DecisionRule("high_risk"))
    b = to_prediction(record(1, source_label="unknown"), DecisionRule("high_risk"))
    assert a == b
    assert "source_label" not in a


def test_rule_rejects_invalid_threshold():
    with pytest.raises(ValueError):
        DecisionRule("no_risks_detected")


def test_read_and_export_run(tmp_path):
    write_run(tmp_path, [record(2, "low"), record(1, "high_risk")])
    assert [r["index"] for r in read_run_records(tmp_path)] == [1, 2]
    out = tmp_path / "out" / "predictions.jsonl"
    counts = export_predictions(tmp_path, out, DecisionRule("suspicious"))
    assert counts == {"malicious": 1, "benign": 1}
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert [r["status"] for r in rows] == ["malicious", "benign"]


def test_read_rejects_duplicates_and_missing_fields(tmp_path):
    write_run(tmp_path / "dup", [record(1), record(1)])
    with pytest.raises(ValueError, match="duplicate"):
        read_run_records(tmp_path / "dup")
    broken = record(1)
    del broken["sha256"]
    write_run(tmp_path / "missing", [broken])
    with pytest.raises(ValueError, match="sha256"):
        read_run_records(tmp_path / "missing")


def load_script(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_csv(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def make_file(directory, name):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_bytes(name.encode())
    return path, hashlib.sha256(name.encode()).hexdigest()


@pytest.mark.skipif(sys.platform == "win32",
                    reason="batch driver runs on the Linux VM (uses fcntl file locks)")
def test_batch_driver_prepare_and_run_with_fake_docker(tmp_path, monkeypatch):
    run_dir, collection, fetch = tmp_path / "run", tmp_path / "col", tmp_path / "fetch"
    (run_dir / "bootstrap").mkdir(parents=True)
    driver_copy = run_dir / "bootstrap" / "batch_driver.py"
    driver_copy.write_bytes((ROOT / "scripts/guarddog/batch_driver.py").read_bytes())
    (run_dir / "bootstrap" / "scan_worker.py").write_text("worker", encoding="utf-8")
    raw = collection / "data/raw"
    malicious, npm, pypi = [], [], []
    for i in range(3):
        path, digest = make_file(raw, f"m{i}.zip")
        malicious.append({"download_status": "downloaded", "artifact_path": str(path),
                          "eco": "npm" if i < 2 else "pypi", "pkg": f"m{i}", "ver": "1",
                          "sha256": digest})
    for i in range(2):
        path, digest = make_file(raw, f"n{i}.tgz")
        npm.append({"download_status": "downloaded", "artifact_path": str(path),
                    "ecosystem": "npm", "package": f"n{i}", "version": "1", "sha256": digest})
    for i in range(2):
        path, digest = make_file(fetch / "raw/pypi", f"b{i}.tar.gz")
        pypi.append({"sample_id": f"pypi:b{i}@1", "package": f"b{i}", "version": "1",
                     "artifact_filename": path.name, "sha256_expected": digest,
                     "sha256_actual": digest, "path": f"raw/pypi/{path.name}",
                     "status": "ok_downloaded", "error": ""})
    write_csv(collection / "data/processed/selected_malicious_downloads.csv", malicious)
    write_csv(collection / "data/processed/npm_candidates_downloads.csv", npm)
    write_csv(fetch / "fetch_results.csv", pypi)
    monkeypatch.setenv("KLTN_GD_RUN_DIR", str(run_dir))
    monkeypatch.setenv("KLTN_COLLECTION_DIR", str(collection))
    monkeypatch.setenv("KLTN_PYPI_FETCH_DIR", str(fetch))
    monkeypatch.setenv("KLTN_JOB_COUNT", "7")
    driver = load_script("gd_batch_driver", "scripts/guarddog/batch_driver.py")
    driver.__file__ = str(driver_copy)
    driver.prepare()
    jobs = json.loads((run_dir / "jobs.json").read_text())
    assert len(jobs) == 7
    assert {j["group"] for j in jobs} == {"datadog_malicious", "npm_candidate_unknown",
                                          "pypi_candidate_unknown"}
    assert "/home/" not in json.dumps(json.loads((run_dir / "config.json").read_text())["notes"])

    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if "--rm" in command:
            out = {"scanner_status": "completed", "risk_label": "low", "risk_score": 1.0}
            return types.SimpleNamespace(returncode=0, stdout=json.dumps(out).encode(),
                                         stderr=b"")
        return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(driver.subprocess, "run", fake_run)
    monkeypatch.setattr(driver, "print", lambda *a, **k: None, raising=False)
    driver.run(pilot=True)
    assert len(list((run_dir / "pilot").glob("*.json"))) == 4  # one per group/ecosystem
    driver.run()
    summary = json.loads((run_dir / "summary.json").read_text())
    assert summary["state"] == "completed" and summary["processed"] == 7
    docker_runs = [c for c in calls if "--rm" in c]
    assert all("--network" in c and c[c.index("--network") + 1] == "none" for c in docker_runs)
    assert all("--read-only" in c for c in docker_runs)
    records = read_run_records(run_dir)
    assert [to_prediction(r)["status"] for r in records] == ["inconclusive"] * 7


def test_fetch_manifest_pypi_offline(tmp_path, monkeypatch):
    fetch = load_script("fetch_manifest_pypi", "scripts/fetch_manifest_pypi.py")
    data = b"sdist-bytes"
    digest = hashlib.sha256(data).hexdigest()

    def fake_get(url, retries=3):
        if url.startswith("https://pypi.org/pypi/"):
            return json.dumps({"urls": [{
                "filename": "ok-1.tar.gz", "digests": {"sha256": digest},
                "url": "https://files.pythonhosted.org/packages/ok-1.tar.gz"}]}).encode()
        return data

    monkeypatch.setattr(fetch, "_get", fake_get)
    rows = [
        {"sample_id": "pypi:ok@1", "package": "ok", "version": "1",
         "artifact_filename": "ok-1.tar.gz", "sha256": digest},
        {"sample_id": "pypi:gone@1", "package": "gone", "version": "1",
         "artifact_filename": "gone-1.tar.gz", "sha256": digest},
        {"sample_id": "pypi:evil@1", "package": "evil", "version": "1",
         "artifact_filename": "../evil.tar.gz", "sha256": digest},
    ]
    write_csv(tmp_path / "manifest.csv", rows)
    out = tmp_path / "out"
    assert fetch.main(["--manifest", str(tmp_path / "manifest.csv"), "--out-dir", str(out)]) == 1
    with (out / "fetch_results.csv").open(encoding="utf-8") as stream:
        results = {r["sample_id"]: r for r in csv.DictReader(stream)}
    assert results["pypi:ok@1"]["status"] == "ok_downloaded"
    assert (out / "raw/pypi/ok-1.tar.gz").read_bytes() == data
    assert results["pypi:gone@1"]["status"] == "error"
    assert results["pypi:evil@1"]["error"] == "unsafe artifact_filename"
    assert not (tmp_path / "evil.tar.gz").exists()
    assert json.loads((out / "fetch_summary.json").read_text())["extracted_or_executed"] is False
    sys.modules.pop("fetch_manifest_pypi", None)
