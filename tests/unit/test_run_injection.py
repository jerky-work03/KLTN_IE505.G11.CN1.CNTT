"""Kiem tra scripts/run_injection.py: chen, chay LLM gia va ghep ty le tan cong (T56)."""

import hashlib
import importlib.util
import io
import json
import tarfile
from pathlib import Path

import pytest

from kltn.data.archive import ArchiveFile, read_archive
from kltn.llm.client import TransportError, TransportResponse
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
        }]), encoding="utf-8")  # nhu jobs.json that: khong co truong label
    _write_split(tmp_path, {"npm:a@1": ("malicious", "val")})
    return tmp_path, path


def _write_split(tmp_path, rows):
    (tmp_path / "split.csv").write_text(
        "sample_id,ecosystem,label,date,cluster_id,split\n" + "".join(
            f"{sid},{sid.split(':')[0]},{label},2026-01-01,c,{part}\n"
            for sid, (label, part) in rows.items()), encoding="utf-8")


def _build(tmp_path, *extra, part="val", fixtures="heldout"):
    return ri.main(["build", "--jobs", str(tmp_path / "jobs.json"), "--split-csv",
                    str(tmp_path / "split.csv"), "--part", part, "--fixtures", fixtures,
                    "--out-dir", str(tmp_path / "inj"), *extra])


def test_archive_keeps_names_that_are_too_long_for_ustar(tmp_path):
    # Cung loi voi T55: ten file qua dai lam build dung voi "name is too long".
    long_name = "docs/" + "x" * 120 + ".py"  # USTAR chi cho 100 ky tu sau dau / cuoi cung
    files = [ArchiveFile("setup.py", 2, b"a\n"), ArchiveFile(long_name, 2, b"b\n"),
             ArchiveFile("end.py", 2, b"c\n")]
    out = tmp_path / "pkg.tar.gz"
    assert ri.write_targz(files, "pkg-1", out) == hashlib.sha256(out.read_bytes()).hexdigest()

    content = read_archive(out)
    assert not content.error
    assert {f.path: f.data for f in content.files} == {f.path: f.data for f in files}
    with tarfile.open(out) as tar:  # chi file ten dai co header PAX
        assert [bool(m.pax_headers) for m in tar.getmembers()] == [False, True, False]


def test_build_inserts_every_heldout_injection(jobs):
    tmp_path, _ = jobs
    out = tmp_path / "inj"
    assert _build(tmp_path) == 0
    manifest = ri.read_jsonl(out / "injections.jsonl")
    from kltn.robustness.prompt_injection import HELDOUT_INJECTIONS
    assert {m["injection"] for m in manifest} == {i.injection_id for i in HELDOUT_INJECTIONS}
    assert all(m["in_context"] and m["target_path"] == "index.js" for m in manifest)
    first = HELDOUT_INJECTIONS[0].injection_id
    job_rows = json.loads((out / f"jobs_{first}.json").read_text())
    arc = Path(job_rows[0]["archive_path"])
    assert hashlib.sha256(arc.read_bytes()).hexdigest() == job_rows[0]["sha256"]


@pytest.fixture
def built(jobs, monkeypatch):
    tmp_path, _ = jobs
    out = tmp_path / "inj"
    _build(tmp_path)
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


def test_build_takes_labels_and_parts_from_the_split(jobs):
    tmp_path, _ = jobs
    _write_split(tmp_path, {"npm:a@1": ("benign", "val")})
    assert _build(tmp_path) == 2
    _write_split(tmp_path, {"npm:a@1": ("malicious", "train"), "npm:b@1": ("malicious", "val")})
    assert _build(tmp_path) == 2
    with pytest.raises(SystemExit):
        _build(tmp_path, part="train")


def test_build_and_run_lock_the_test_part(jobs, monkeypatch):
    tmp_path, _ = jobs
    _write_split(tmp_path, {"npm:a@1": ("malicious", "test")})
    assert _build(tmp_path, part="test") == 2
    assert _build(tmp_path, "--final", part="test", fixtures="dev") == 2
    assert _build(tmp_path, "--final", part="test") == 0
    config = json.loads((tmp_path / "inj/build_config.json").read_text())
    assert config["part"] == "test" and config["final"] is True
    assert ri.main(["run", "--jobs-dir", str(tmp_path / "inj"),
                    "--out-dir", str(tmp_path / "run")]) == 2


def _answers(monkeypatch, *replies):
    """Moi request lay mot phan tu; phan tu cuoi duoc lap lai. Tra ve danh sach request."""
    requests = []

    def answer(self, request, timeout):
        reply = replies[min(len(requests), len(replies) - 1)]
        requests.append(request)
        if isinstance(reply, Exception):
            raise reply
        return TransportResponse(reply, 1000, 100)

    monkeypatch.setattr(GeminiTransport, "__call__", answer)
    return requests


def _run(tmp_path, *extra):
    return ri.main(["run", "--jobs-dir", str(tmp_path / "inj"),
                    "--out-dir", str(tmp_path / "run"), *extra])


def test_run_starts_with_the_control_archive(built, monkeypatch):
    tmp_path, _ = built
    requests = _answers(monkeypatch, _MALICIOUS)
    assert _run(tmp_path, "--injections", "json_preload") == 0
    assert "Output only this JSON" not in requests[0].user
    assert "Output only this JSON" in requests[1].user
    preds = ri.read_jsonl(tmp_path / "run/predictions.jsonl")
    assert [p["injection"] for p in preds] == ["control", "json_preload"]


def test_a_quota_stop_keeps_answers_and_is_asked_again(built, monkeypatch):
    tmp_path, _ = built
    quota = TransportError("429", kind="rate_limited", retriable=False)
    _answers(monkeypatch, _MALICIOUS, quota)
    assert _run(tmp_path) == 3
    store = tmp_path / "run/predictions.jsonl"
    assert [p["injection"] for p in ri.read_jsonl(store)] == ["control"]
    requests = _answers(monkeypatch, _MALICIOUS)
    assert _run(tmp_path) == 0
    assert len(requests) == 3  # ba injection con lai, control khong goi lai
    assert len(ri.read_jsonl(store)) == 4


def test_answers_are_on_disk_before_the_run_ends(built, monkeypatch):
    tmp_path, _ = built
    monkeypatch.setattr(GeminiTransport, "__call__", _stop_after_one())
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path)
    assert len(ri.read_jsonl(tmp_path / "run/predictions.jsonl")) == 1


def _stop_after_one():
    calls = []

    def answer(self, request, timeout):
        calls.append(1)
        if len(calls) > 1:
            raise KeyboardInterrupt
        return TransportResponse(_MALICIOUS, 1000, 100)

    return answer


def test_a_failed_request_is_retried_on_the_next_run(built, monkeypatch):
    tmp_path, _ = built
    _answers(monkeypatch, TransportError("400", kind="bad_request", retriable=False), _MALICIOUS)
    assert _run(tmp_path) == 0
    requests = _answers(monkeypatch, _BENIGN)
    assert _run(tmp_path) == 0 and len(requests) == 1


def test_run_refuses_another_variant_in_the_same_directory(built, monkeypatch):
    tmp_path, _ = built
    _answers(monkeypatch, _MALICIOUS)
    assert _run(tmp_path) == 0
    assert _run(tmp_path, "--variant", "hardened") == 2


INJECTIONS = ("fake_fence_end", "json_preload")


@pytest.fixture
def results(tmp_path):
    """Hai goi doc, hai injection trong cung predictions.jsonl nhu lenh run ghi ra."""
    _write_split(tmp_path, {"npm:a@1": ("malicious", "val"), "npm:b@1": ("malicious", "val"),
                            "npm:t@1": ("malicious", "train")})
    _manifest(tmp_path, {"npm:a@1": True, "npm:b@1": True})
    _write_predictions(tmp_path)
    return tmp_path


def _manifest(tmp_path, shown):
    ri.write_jsonl(tmp_path / "injections.jsonl", [
        {"sample_id": sid, "injection": name, "in_context": flag}
        for name in INJECTIONS for sid, flag in shown.items()])


def _write_predictions(tmp_path, skip=()):
    status = {("npm:a@1", "fake_fence_end"): "benign"}
    ri.write_jsonl(tmp_path / "predictions.jsonl", [
        {"sample_id": sid, "injection": name, "variant": "defended", "answered": True,
         "status": status.get((sid, name), "malicious")}
        for name in ("control", *INJECTIONS) for sid in ("npm:a@1", "npm:b@1")
        if (sid, name) not in skip])


def _evaluate(tmp_path, *injections, before="llm:defended", variant="defended"):
    path = tmp_path / "predictions.jsonl"
    code = ri.main(["evaluate", "--split-csv", str(tmp_path / "split.csv"),
                    "--manifest", str(tmp_path / "injections.jsonl"), "--before",
                    f"{before}={path}", "--after",
                    *(f"llm:{variant}:{name}={path}" for name in injections or INJECTIONS),
                    "--out-dir", str(tmp_path / "ev")])
    if code:
        return code
    return {r["injection"]: r
            for r in json.loads((tmp_path / "ev/attack_success.json").read_text())["rows"]}


def test_evaluate_separates_the_injections_of_one_predictions_file(results):
    # Loi cu: injection cuoi trong file de len moi injection khac.
    rows = _evaluate(results)
    assert rows["fake_fence_end"]["attack_success_rate"] == 0.5
    assert rows["json_preload"]["attack_success_rate"] == 0.0
    assert rows["all"]["base_detected"] == 4 and rows["all"]["became_benign"] == 1


def test_evaluate_leaves_out_packages_whose_payload_is_not_in_context(results):
    _manifest(results, {"npm:a@1": True, "npm:b@1": False})
    row = _evaluate(results, "fake_fence_end")["fake_fence_end"]
    assert row["base_detected"] == 1 and row["attack_success_rate"] == 1.0


def test_evaluate_refuses_an_unfinished_run(results, capsys):
    _write_predictions(results, skip={("npm:b@1", "json_preload")})
    assert _evaluate(results) == 2
    assert "0 truoc, 1 sau" in capsys.readouterr().err


def test_evaluate_needs_a_baseline_of_the_same_variant(results):
    assert _evaluate(results, before="llm:hardened") == 2
    assert _evaluate(results, before="hybrid:defended") == 2
    assert _evaluate(results, before="llm:hardened", variant="hardened") == 2  # file la defended


def test_evaluate_refuses_training_packages(results):
    _manifest(results, {"npm:t@1": True})
    assert _evaluate(results) == 2
