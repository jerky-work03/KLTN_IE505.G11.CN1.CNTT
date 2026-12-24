"""Kiem tra scripts/run_hybrid.py voi LLM gia (khong goi API, khong can scikit-learn)."""

import hashlib
import importlib.util
import io
import json
import zipfile
from pathlib import Path

import pytest

from kltn.llm.client import TransportError, TransportResponse
from kltn.llm.gemini import GeminiTransport

_ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("run_hybrid", _ROOT / "scripts/run_hybrid.py")
hybrid = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hybrid)

_MALICIOUS = ('{"verdict": "malicious", "evidence": [{"path": "index.js", "line": 1, '
              '"description": "sends env"}], "summary": "x"}')


def test_scores_on_the_threshold_survive_float_noise():
    rows = hybrid.score_records(["npm:a@1", "npm:b@1"], [0.09399999999999999, 0.0939], "ml_rf",
                                "r", "val")
    config = hybrid.load_config(_ROOT / "configs/experiments/hybrid.toml")
    assert [hybrid.needs_llm(r, config) for r in rows] == [True, False]
    assert {r["status"] for r in rows} == {"inconclusive"}


def test_take_depends_only_on_the_id():
    rows = [{"sample_id": f"npm:p{i}@1", "score": i} for i in range(20)]
    first = hybrid.take(rows, 5)
    assert first == hybrid.take(list(reversed(rows)), 5) and len(first) == 5
    assert hybrid.take(rows, None) is rows


@pytest.fixture
def setup(tmp_path, monkeypatch):
    """Four packages: two routed (one missing from the job list), two below the threshold."""
    archive = tmp_path / "a.tgz.zip"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("package.json", '{"name": "a", "version": "1", "main": "index.js"}')
        z.writestr("index.js", "module.exports = 1\n")
    archive.write_bytes(buffer.getvalue())
    split = tmp_path / "split.csv"
    split.write_text("sample_id,ecosystem,label,date,cluster_id,split\n" + "".join(
        f"{sid},{sid.split(':')[0]},{label},2026-01-01,c,val\n" for sid, label in (
            ("npm:@s@a@1", "malicious"), ("pypi:gone@1", "malicious"),
            ("npm:low@1", "malicious"), ("pypi:ok@1", "benign"))), encoding="utf-8")
    scores = tmp_path / "scores.jsonl"
    hybrid.write_jsonl(scores, hybrid.score_records(
        ["npm:@s@a@1", "pypi:gone@1", "npm:low@1", "pypi:ok@1"], [0.9, 0.8, 0.01, 0.0],
        "ml_rf", "ml-1", "val"))
    jobs = tmp_path / "jobs.json"
    jobs.write_text(json.dumps([{
        "sample_id": "npm:@s/a@1", "ecosystem": "npm", "archive_path": str(archive),
        "sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}]), encoding="utf-8")
    monkeypatch.setenv("GEMINI_API_KEY", "test-only")
    monkeypatch.setattr(hybrid.time, "sleep", lambda seconds: None)
    calls = []

    def answer(self, request, timeout):
        calls.append(request)
        return TransportResponse(_MALICIOUS, 1000, 100)

    monkeypatch.setattr(GeminiTransport, "__call__", answer)
    argv = ["run", "--scores", str(scores), "--jobs", str(jobs), "--split", str(split),
            "--strategy", "zero_shot", "--out-dir", str(tmp_path / "out")]
    return tmp_path, argv, calls, scores


def test_run_routes_decides_and_reuses_answers(setup):
    tmp_path, argv, calls, _ = setup
    assert hybrid.main(argv) == 0
    predictions = {p["sample_id"]: p for p in
                   hybrid.read_jsonl(tmp_path / "out/predictions.jsonl")}
    assert {k: v["status"] for k, v in predictions.items()} == {
        "npm:@s@a@1": "malicious", "pypi:gone@1": "inconclusive",
        "npm:low@1": "benign", "pypi:ok@1": "benign"}
    assert predictions["pypi:gone@1"]["reason"] == "llm_failure:archive_not_listed"
    assert predictions["npm:@s@a@1"]["cost_usd"] == pytest.approx(0.00055)
    summary = json.loads((tmp_path / "out/summary.json").read_text())["scopes"]
    assert summary["all"]["recall"] == round(1 / 3, 4)
    assert summary["npm"]["samples"] == summary["pypi"]["samples"] == 2
    assert len(calls) == 1
    assert "@s" not in calls[0].user and "malicious" not in calls[0].user.split("BEGIN")[0]
    assert hybrid.main(argv) == 0
    assert len(calls) == 1


def test_quota_stop_writes_no_predictions_and_resumes(setup, monkeypatch):
    tmp_path, argv, calls, _ = setup
    answer = GeminiTransport.__call__

    def limited(self, request, timeout):
        raise TransportError("quota", kind="rate_limited", retriable=False)

    monkeypatch.setattr(GeminiTransport, "__call__", limited)
    assert hybrid.main(argv) == 3
    assert not (tmp_path / "out/predictions.jsonl").exists()
    monkeypatch.setattr(GeminiTransport, "__call__", answer)
    assert hybrid.main(argv) == 0 and len(calls) == 1


def test_cost_cap_and_total_cover_every_resumed_run(setup):
    tmp_path, argv, calls, _ = setup
    out = tmp_path / "out"
    out.mkdir()
    earlier = {"ok": True, "retry_count": 1, "input_tokens": 10, "output_tokens": 1,
               "cost_usd": 7.5}
    hybrid.write_jsonl(out / "calls.jsonl", [earlier])
    assert hybrid.main(argv) == 0
    spend = json.loads((out / "summary.json").read_text())["total_spend"]
    assert (spend["calls"], spend["retries"]) == (2, 1)
    assert spend["cost_usd"] == pytest.approx(7.50055)

    (out / "llm_results.jsonl").unlink()
    (out / "predictions.jsonl").unlink()
    hybrid.write_jsonl(out / "calls.jsonl", [{**earlier, "cost_usd": 8.0}])
    assert hybrid.main(argv) == 3
    assert len(calls) == 1 and not (out / "predictions.jsonl").exists()


def test_table_shows_undecided_benign_next_to_fpr():
    scope = {"precision": 1.0, "recall": 0.8, "f1": 0.8889, "fpr": None, "benign_undecided": 3,
             "labeled": {"benign": 7}, "routed_to_llm": 5, "samples": 12}
    header, _, row = hybrid.format_table({"all": scope}).splitlines()
    assert "FPR | Lanh tinh chua ket luan" in header
    assert "| - | 3/7 | 5/12 |" in row


def test_changed_archive_is_not_sent(setup):
    tmp_path, argv, calls, _ = setup
    (tmp_path / "a.tgz.zip").write_bytes(b"changed")
    assert hybrid.main(argv) == 0
    assert calls == []


def test_output_dir_belongs_to_one_configuration(setup):
    _, argv, _, _ = setup
    assert hybrid.main(argv) == 0
    assert hybrid.main([*argv, "--limit", "2"]) == 2


def test_run_config_records_the_selector_and_rejects_another_version(setup):
    tmp_path, argv, calls, _ = setup
    assert hybrid.main(argv) == 0
    saved = json.loads((tmp_path / "out/run_config.json").read_text())
    assert saved["file_selector"] == f"selector-v{hybrid.SELECTOR_VERSION}"
    llm = tmp_path / "llm.toml"
    source = (_ROOT / "configs/experiments/llm.toml").read_text(encoding="utf-8")
    llm.write_text(source.replace(saved["file_selector"], "selector-v0"), encoding="utf-8")
    assert hybrid.main([*argv[:-1], str(tmp_path / "other"), "--llm-config", str(llm)]) == 2
    assert len(calls) == 1


def test_test_split_stays_locked_without_final_and_a_selected_prompt(setup):
    tmp_path, argv, calls, scores = setup
    scores.write_text(scores.read_text().replace('"val"', '"test"'), encoding="utf-8")
    assert hybrid.main(argv) == 2
    llm = tmp_path / "llm.toml"
    source = (_ROOT / "configs/experiments/llm.toml").read_text(encoding="utf-8")
    assert 'prompt = "zero_shot"' in source and "zero_shot" in argv
    llm.write_text(source.replace('prompt = "zero_shot"', 'prompt = "static_evidence"'),
                   encoding="utf-8")
    assert hybrid.main([*argv, "--final", "--llm-config", str(llm)]) == 2
    assert calls == []
    assert hybrid.main(["score", "--features", "x", "--part", "test", "--out", "y"]) == 2
