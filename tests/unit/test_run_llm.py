"""Kiem tra scripts/run_llm.py voi LLM gia (khong goi API)."""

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
_spec = importlib.util.spec_from_file_location("run_llm", _ROOT / "scripts/run_llm.py")
llm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(llm)

_BAD = ('{"verdict": "malicious", "evidence": [{"path": "index.js", "line": 1, '
        '"description": "x"}], "summary": "x"}')
_GOOD = '{"verdict": "benign", "evidence": [], "summary": "x"}'


def _rows(per_group=6, split="val"):
    return [{"sample_id": f"{e}:{label[:3]}{i}@1", "ecosystem": e, "label": label,
             "cluster_id": f"{e}{label}{i // 2}", "split": split, "date": "2026-01-01"}
            for e in ("npm", "pypi") for label in ("malicious", "benign")
            for i in range(per_group)]


def test_selection_is_balanced_unique_per_cluster_and_order_free():
    rows = _rows()
    chosen = llm.select_samples(rows, "val", 3)
    assert len(chosen) == 12 and len({r["cluster_id"] for r in chosen}) == 12
    assert chosen == llm.select_samples(list(reversed(rows)), "val", 3)
    with pytest.raises(ValueError, match="only 3 clusters"):
        llm.select_samples(rows, "val", 4)


def test_committed_validation_list_matches_the_rule():
    path = _ROOT / "data/manifests/llm_val_200.csv"
    with (_ROOT / "data/manifests/split_v1.csv").open(encoding="utf-8", newline="") as source:
        rows = list(llm.csv.DictReader(source))
    assert llm.read_samples(path) == llm.select_samples(rows, "val", 50)


def test_committed_test_list_is_the_whole_test_split():
    split = _ROOT / "data/manifests/split_v1.csv"
    with split.open(encoding="utf-8", newline="") as source:
        rows = list(llm.csv.DictReader(source))
    listed = llm.read_samples(_ROOT / "data/manifests/llm_test_1230.csv")
    assert listed == llm.select_all(list(reversed(rows)), "test")
    assert len(listed) == sum(r["split"] == "test" for r in rows) == 1230
    llm.check_split(listed, split)


def test_select_command_writes_the_whole_split(tmp_path):
    out = tmp_path / "list.csv"
    assert llm.main(["select", "--part", "test", "--all", "--out", str(out)]) == 0
    assert out.read_bytes() == (
        _ROOT / "data/manifests/llm_test_1230.csv").read_bytes().replace(b"\r\n", b"\n")
    with pytest.raises(SystemExit):
        llm.main(["select", "--part", "test", "--all", "--per-group", "5", "--out", str(out)])


@pytest.fixture
def setup(tmp_path, monkeypatch):
    jobs, samples = [], []
    for name, label in (("a", "malicious"), ("b", "benign")):
        archive = tmp_path / f"{name}.zip"
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as z:
            z.writestr("package.json", "{}")
            z.writestr("index.js", f"module.exports = '{name}-code'\n")
        archive.write_bytes(buffer.getvalue())
        jobs.append({"sample_id": f"npm:{name}@1", "ecosystem": "npm",
                     "archive_path": str(archive),
                     "sha256": hashlib.sha256(archive.read_bytes()).hexdigest()})
        samples.append(f"npm:{name}@1,npm,{label},c{name},val\n")
    (tmp_path / "jobs.json").write_text(json.dumps(jobs), encoding="utf-8")
    (tmp_path / "s.csv").write_text("sample_id,ecosystem,label,cluster_id,split\n"
                                    + "".join(samples), encoding="utf-8")
    monkeypatch.setenv("GEMINI_API_KEY", "test-only")
    monkeypatch.setattr(llm.hybrid.time, "sleep", lambda seconds: None)
    calls = []

    def answer(self, request, timeout):
        calls.append(request)
        return TransportResponse(_BAD if "a-code" in request.user else _GOOD, 1000, 100)

    monkeypatch.setattr(GeminiTransport, "__call__", answer)
    argv = ["run", "--samples", str(tmp_path / "s.csv"), "--jobs", str(tmp_path / "jobs.json"),
            "--strategies", "zero_shot,static_evidence", "--out-dir", str(tmp_path / "out"),
            "--split", str(tmp_path / "s.csv")]
    return tmp_path, argv, calls


def test_run_then_report(setup):
    tmp_path, argv, calls = setup
    assert llm.main(argv) == 0 and len(calls) == 4
    assert llm.main(argv) == 0 and len(calls) == 4  # answers are reused
    scores = tmp_path / "scores.jsonl"
    llm.hybrid.write_jsonl(scores, [{"sample_id": "npm:a@1", "score": 0.01, "status": "x"},
                                    {"sample_id": "npm:b@1", "score": 0.9, "status": "x"}])
    assert llm.main(["report", "--samples", str(tmp_path / "s.csv"), "--out-dir",
                     str(tmp_path / "out"), "--scores", str(scores)]) == 0
    report = json.loads((tmp_path / "out/report.json").read_text())
    zero = report["metrics"]["zero_shot"]["all"]
    assert (zero["tp"], zero["tn"], zero["f1"]) == (1, 1, 1.0)
    assert report["metrics"]["hybrid_zero_shot"]["all"]["fn"] == 1  # below the ML threshold
    assert report["details"]["hybrid"] == {"llm_calls": 1, "of": 2}
    assert report["total_spend"]["calls"] == 4
    assert report["details"]["zero_shot"]["cost_usd_mean"] == pytest.approx(0.00055)


def test_quota_stop_resumes_and_partial_strategy_is_not_reported(setup, monkeypatch, capsys):
    tmp_path, argv, _ = setup
    answer, count = GeminiTransport.__call__, []

    def limited(self, request, timeout):
        count.append(1)
        if len(count) > 1:
            raise TransportError("quota", kind="rate_limited", retriable=False)
        return answer(self, request, timeout)

    monkeypatch.setattr(GeminiTransport, "__call__", limited)
    assert llm.main(argv) == 3
    report = ["report", "--samples", str(tmp_path / "s.csv"), "--out-dir", str(tmp_path / "out")]
    assert llm.main(report) == 0
    assert "bo qua" in capsys.readouterr().out
    monkeypatch.setattr(GeminiTransport, "__call__", answer)
    assert llm.main(argv) == 0


def test_locks(setup):
    tmp_path, argv, calls = setup
    assert llm.main([*argv[:6], "few_shot", *argv[7:]]) == 2
    path = tmp_path / "s.csv"
    path.write_text(path.read_text().replace(",val", ",test"), encoding="utf-8")
    assert llm.main(argv) == 2
    assert llm.main([*argv, "--final"]) == 2  # two prompts, only one was selected
    other = [*argv[:6], "static_evidence", *argv[7:]]
    assert llm.main([*other, "--final"]) == 2
    selected = [*argv[:6], "zero_shot", *argv[7:]]
    assert llm.main(selected) == 2
    assert calls == []
    assert llm.main([*selected, "--final"]) == 0
    assert len(calls) == 2


def test_list_that_disagrees_with_the_split_file_is_refused(setup, capsys):
    tmp_path, argv, calls = setup
    split = tmp_path / "split.csv"
    original = (tmp_path / "s.csv").read_text()
    for change in ((",val", ",test"), ("malicious", "benign"), ("npm:a@1", "npm:z@1")):
        split.write_text(original.replace(*change), encoding="utf-8")
        assert llm.main([*argv[:-1], str(split)]) == 2
        assert "Danh sach khong hop le" in capsys.readouterr().err
    assert calls == []


def test_undecided_malicious_is_missed_and_undecided_benign_is_apart():
    truth = {"npm:a@1": {"label": "malicious", "ecosystem": "npm"},
             "npm:b@1": {"label": "benign", "ecosystem": "npm"}}
    flags = llm.to_flags({"npm:a@1": {"status": "inconclusive"}, "npm:b@1": {"status": "error"}})
    result = llm.evaluate(truth, flags)
    assert (result["fn"], result["fp"], result["tn"], result["benign_missing"]) == (1, 0, 0, 1)
    assert llm.f1_interval(truth, {"npm:a@1": True, "npm:b@1": False}, 50) == [1.0, 1.0]
    right = {"npm:a@1": True, "npm:b@1": False}
    compared = llm.mcnemar(truth, llm.undecided_as_wrong(truth, flags), right)
    assert (compared["a_correct_b_wrong"], compared["b_correct_a_wrong"]) == (0, 2)


def _add_twin(tmp_path, name="c"):
    """A third package whose archive, and so whose prompt, equals that of npm:a@1."""
    jobs = json.loads((tmp_path / "jobs.json").read_text(encoding="utf-8"))
    jobs.append({**jobs[0], "sample_id": f"npm:{name}@1"})
    (tmp_path / "jobs.json").write_text(json.dumps(jobs), encoding="utf-8")
    with (tmp_path / "s.csv").open("a", encoding="utf-8") as stream:
        stream.write(f"npm:{name}@1,npm,malicious,ca,val\n")


def _report(tmp_path):
    assert llm.main(["report", "--samples", str(tmp_path / "s.csv"),
                     "--out-dir", str(tmp_path / "out")]) == 0
    return json.loads((tmp_path / "out/report.json").read_text())


def test_package_with_an_identical_prompt_is_recorded_and_reported(setup):
    tmp_path, argv, calls = setup
    _add_twin(tmp_path)
    argv[6] = "zero_shot"
    store = tmp_path / "out/llm_results.jsonl"
    assert llm.main(argv) == 0 and len(calls) == 2  # one request for both twins
    rows = llm.hybrid.read_jsonl(store)
    assert {r["sample_id"] for r in rows} == {"npm:a@1", "npm:b@1", "npm:c@1"}
    [reused] = [r for r in rows if r.get("reused_from")]
    assert {reused["sample_id"], reused["reused_from"]} == {"npm:a@1", "npm:c@1"}
    before = store.read_bytes()
    assert llm.main(argv) == 0 and len(calls) == 2
    assert store.read_bytes() == before  # a finished run adds nothing
    report = _report(tmp_path)
    assert report["metrics"]["zero_shot"]["all"]["tp"] == 2
    details = report["details"]["zero_shot"]
    assert (details["answered"], details["reused"]) == (3, 1)
    assert details["cost_usd_mean"] == pytest.approx(0.00055)  # two real requests
    assert details["cost_usd_total"] == pytest.approx(0.0011)
    assert details["cost_usd_per_package"] == pytest.approx(0.0011 / 3, abs=1e-6)


def test_rerun_fills_the_package_an_older_run_left_out(setup):
    tmp_path, argv, calls = setup
    _add_twin(tmp_path)
    argv[6] = "zero_shot"
    assert llm.main(argv) == 0
    store = tmp_path / "out/llm_results.jsonl"
    rows = llm.hybrid.read_jsonl(store)
    # Before the fix the reused answer was dropped; an earlier quota error could stay last.
    [lost] = [r for r in rows if r.get("reused_from")]
    error = llm.hybrid.failure_record(lost["sample_id"], "zero_shot", None, "rate_limited")
    for old in ([], [error]):
        llm.hybrid.write_jsonl(store, [*old, *(r for r in rows if r is not lost)])
        assert llm.main(argv) == 0 and len(calls) == 2  # no new request
        assert llm.latest(llm.hybrid.read_jsonl(store))["zero_shot"][
            llm.match_key(lost["sample_id"])]["answered"]
        assert _report(tmp_path)["metrics"]["zero_shot"]["all"]["tp"] == 2


def test_report_leaves_out_mislabelled_packages(setup, capsys):
    tmp_path, argv, _ = setup
    assert llm.main(argv) == 0
    split = tmp_path / "split.csv"
    split.write_text((tmp_path / "s.csv").read_text(), encoding="utf-8")
    exclude = tmp_path / "exclude.csv"
    report = ["report", "--samples", str(tmp_path / "s.csv"), "--out-dir", str(tmp_path / "out"),
              "--split", str(split), "--exclude", str(exclude)]
    exclude.write_text("sample_id,reason\nnpm:b@1,gui du lieu ra ngoai\n", encoding="utf-8")
    assert llm.main(report) == 0
    result = json.loads((tmp_path / "out/report.json").read_text())
    assert result["samples"] == 1 and result["excluded"] == {"npm:b@1": "gui du lieu ra ngoai"}
    zero = result["metrics"]["zero_shot"]["all"]
    assert (zero["tp"], zero["tn"], zero["fp"]) == (1, 0, 0)
    assert result["details"]["zero_shot"]["answered"] == 1
    assert "Loai 1 goi" in capsys.readouterr().out
