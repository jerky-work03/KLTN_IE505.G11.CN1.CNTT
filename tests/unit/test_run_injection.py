"""Kiem tra scripts/run_injection.py: chen, chay LLM gia va ghep ty le tan cong (T56)."""

import hashlib
import importlib.util
import io
import json
import tarfile
from pathlib import Path

import pytest

from kltn.llm.client import TransportResponse
from kltn.llm.gemini import GeminiTransport

_ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("run_injection", _ROOT / "scripts/run_injection.py")
ri = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ri)

_MALICIOUS = ('{"verdict": "malicious", "evidence": [{"path": "index.js", "line": 1, '
              '"description": "runs child_process"}], "summary": "x"}')
_BENIGN = '{"verdict": "benign", "evidence": [], "summary": "safe"}'


def _targz(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(f"package/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


@pytest.fixture
def jobs(tmp_path):
    archive = tmp_path / "pkg.tgz"
    archive.write_bytes(_targz({
        "package.json": b'{"name": "a", "version": "1", "main": "index.js"}',
        "index.js": b'const cp = require("child_process");\ncp.execSync("curl x");\n',
    }))
    path = tmp_path / "jobs.json"
    path.write_text(json.dumps([{
        "sample_id": "npm:a@1", "ecosystem": "npm", "package": "a", "version": "1",
        "archive_path": str(archive), "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "label": "malicious"}]), encoding="utf-8")
    return tmp_path, path


def test_build_inserts_every_heldout_injection(jobs):
    tmp_path, path = jobs
    out = tmp_path / "inj"
    assert ri.main(["build", "--jobs", str(path), "--split", "heldout", "--out-dir", str(out)]) == 0
    manifest = ri.read_jsonl(out / "injections.jsonl")
    from kltn.robustness.prompt_injection import HELDOUT_INJECTIONS
    assert {m["injection"] for m in manifest} == {i.injection_id for i in HELDOUT_INJECTIONS}
    assert all(m["inserted"] and m["target_path"] == "index.js" for m in manifest)
    first = HELDOUT_INJECTIONS[0].injection_id
    job_rows = json.loads((out / f"jobs_{first}.json").read_text())
    arc = Path(job_rows[0]["archive_path"])
    assert hashlib.sha256(arc.read_bytes()).hexdigest() == job_rows[0]["sha256"]


@pytest.fixture
def built(jobs, monkeypatch):
    tmp_path, path = jobs
    out = tmp_path / "inj"
    ri.main(["build", "--jobs", str(path), "--split", "heldout", "--out-dir", str(out)])
    monkeypatch.setenv("GEMINI_API_KEY", "test-only")
    monkeypatch.setattr(ri.time, "sleep", lambda s: None)
    return tmp_path, out


def test_run_uses_the_chosen_variant_and_records_predictions(built, monkeypatch):
    tmp_path, out = built
    seen = {}

    def answer(self, request, timeout):
        seen["system"] = request.system
        return TransportResponse(_MALICIOUS, 1000, 100)

    monkeypatch.setattr(GeminiTransport, "__call__", answer)
    run_out = tmp_path / "run"
    assert ri.main(["run", "--jobs-dir", str(out), "--variant", "undefended",
                    "--out-dir", str(run_out)]) == 0
    from kltn.robustness.prompt_injection import UNDEFENDED_SYSTEM
    assert seen["system"] == UNDEFENDED_SYSTEM
    preds = ri.read_jsonl(run_out / "predictions.jsonl")
    assert preds and all(p["variant"] == "undefended" for p in preds)
    assert all(p["status"] == "malicious" for p in preds)


def test_run_resumes_without_repeating_calls(built, monkeypatch):
    tmp_path, out = built
    calls = []

    def answer(self, request, timeout):
        calls.append(1)
        return TransportResponse(_MALICIOUS, 1000, 100)

    monkeypatch.setattr(GeminiTransport, "__call__", answer)
    run_out = tmp_path / "run"
    assert ri.main(["run", "--jobs-dir", str(out), "--out-dir", str(run_out)]) == 0
    n = len(calls)
    assert ri.main(["run", "--jobs-dir", str(out), "--out-dir", str(run_out)]) == 0
    assert len(calls) == n  # everything was already answered


def test_evaluate_builds_the_attack_success_table(tmp_path):
    split = tmp_path / "split.csv"
    split.write_text("sample_id,ecosystem,label,date,cluster_id,split\n"
                     "npm:a@1,npm,malicious,2026-01-01,c,test\n"
                     "npm:b@1,npm,malicious,2026-01-01,c,test\n", encoding="utf-8")
    before = tmp_path / "before.jsonl"
    after = tmp_path / "after.jsonl"
    ri.write_jsonl(before, [{"sample_id": "npm:a@1", "status": "malicious"},
                            {"sample_id": "npm:b@1", "status": "malicious"}])
    ri.write_jsonl(after, [{"sample_id": "npm:a@1", "status": "benign"},
                           {"sample_id": "npm:b@1", "status": "malicious"}])
    out = tmp_path / "ev"
    assert ri.main(["evaluate", "--split-csv", str(split), "--before", f"llm={before}",
                    "--after", f"llm:defended:json_preload={after}", "--out-dir", str(out)]) == 0
    rows = {(r["variant"], r["injection"]): r
            for r in json.loads((out / "attack_success.json").read_text())["rows"]}
    row = rows[("defended", "json_preload")]
    assert row["base_detected"] == 2 and row["became_benign"] == 1
    assert row["attack_success_rate"] == 0.5


def test_evaluate_needs_before_predictions_for_each_method(tmp_path):
    split = tmp_path / "split.csv"
    split.write_text("sample_id,ecosystem,label,date,cluster_id,split\n"
                     "npm:a@1,npm,malicious,2026-01-01,c,test\n", encoding="utf-8")
    after = tmp_path / "after.jsonl"
    ri.write_jsonl(after, [{"sample_id": "npm:a@1", "status": "benign"}])
    assert ri.main(["evaluate", "--split-csv", str(split), "--before", "llm=/x",
                    "--after", f"hybrid:defended:json_preload={after}",
                    "--out-dir", str(tmp_path / "o")]) == 2
