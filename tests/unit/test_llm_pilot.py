"""Kiem tra cac ham thuan cua scripts/pilot_llm.py (khong doc archive, khong goi API)."""
import importlib.util
import json
from pathlib import Path

_PATH = Path(__file__).resolve().parents[2] / "scripts" / "pilot_llm.py"
_spec = importlib.util.spec_from_file_location("pilot_llm", _PATH)
pilot = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pilot)


def _job(sample_id, ecosystem, group):
    return {"sample_id": sample_id, "ecosystem": ecosystem, "group": group,
            "archive_path": f"/x/{sample_id}", "sha256": "0" * 64}


def test_malicious_sample_id_matches_guarddog_job_ids():
    assert pilot.malicious_sample_id({"eco": "npm", "pkg": "@scope@name", "ver": "1.0.0"}) \
        == "npm:@scope/name@1.0.0"
    assert pilot.malicious_sample_id({"eco": "pypi", "pkg": "evil", "ver": "0.1"}) \
        == "pypi:evil@0.1"


def test_date_index_marks_basis_and_skips_missing_dates():
    dates = pilot.date_index(
        [{"eco": "npm", "pkg": "a", "ver": "1", "date": "2023-05-01"},
         {"eco": "npm", "pkg": "b", "ver": "1", "date": ""}],
        [{"sample_id": "npm:c@1", "release_date": "2024-02-14"},
         {"sample_id": "npm:d@1", "release_date": ""}])
    assert dates == {"npm:a@1": ("2023-05-01", "discovery"),
                     "npm:c@1": ("2024-02-14", "release")}


def test_dates_join_pypi_names_in_normalised_form():
    dates = pilot.date_index(
        [{"eco": "pypi", "pkg": "Evil_Pkg", "ver": "1", "date": "2023-01-01"}],
        [{"sample_id": "pypi:pyld@3.0.0", "release_date": "2021-01-01"}])
    jobs = [_job("pypi:PyLD@3.0.0", "pypi", "pypi_candidate_unknown"),
            _job("pypi:evil.pkg@1", "pypi", "datadog_malicious")]
    chosen, info = pilot.choose_samples(jobs, dates, total=2)
    assert {s["sample_id"] for s in chosen} == {"pypi:PyLD@3.0.0", "pypi:evil.pkg@1"}
    assert info["missing_date"] == {}
    assert pilot.match_key("npm:@Scope/A_b@1") == "npm:@Scope/A_b@1"


def test_choose_samples_replaces_unusable_packages():
    jobs = [_job(f"pypi:p{i}@1", "pypi", "datadog_malicious") for i in range(4)]
    dates = {j["sample_id"]: ("2023-01-01", "discovery") for j in jobs}
    chosen, info = pilot.choose_samples(jobs, dates, total=2,
                                        usable=lambda j: j["sample_id"] != "pypi:p0@1")
    assert [s["sample_id"] for s in chosen] == ["pypi:p1@1", "pypi:p2@1"]
    assert info["skipped_no_content"] == ["pypi:p0@1"]


def test_quotas_spread_evenly():
    keys = [("npm", "a"), ("npm", "b"), ("pypi", "a"), ("pypi", "b")]
    assert list(pilot.quotas(50, keys).values()) == [13, 13, 12, 12]
    assert pilot.quotas(10, []) == {}


def test_choose_samples_takes_earliest_per_group():
    jobs = [_job("npm:m1@1", "npm", "datadog_malicious"),
            _job("npm:m2@1", "npm", "datadog_malicious"),
            _job("npm:b1@1", "npm", "npm_candidate_unknown"),
            _job("npm:b2@1", "npm", "npm_candidate_unknown"),
            _job("npm:nodate@1", "npm", "npm_candidate_unknown")]
    dates = {"npm:m1@1": ("2024-01-01", "discovery"), "npm:m2@1": ("2022-01-01", "discovery"),
             "npm:b1@1": ("2023-06-01", "release"), "npm:b2@1": ("2021-06-01", "release")}
    chosen, info = pilot.choose_samples(jobs, dates, total=2)
    assert [s["sample_id"] for s in chosen] == ["npm:m2@1", "npm:b2@1"]
    assert chosen[0]["date_basis"] == "discovery"
    assert info["missing_date"] == {"npm/npm_candidate_unknown": 1}


def test_choose_samples_is_independent_of_job_order():
    jobs = [_job(f"pypi:p{i}@1", "pypi", "datadog_malicious") for i in range(5)]
    dates = {j["sample_id"]: ("2023-01-01", "discovery") for j in jobs}
    first, _ = pilot.choose_samples(jobs, dates, total=3)
    second, _ = pilot.choose_samples(list(reversed(jobs)), dates, total=3)
    assert first == second


def test_done_keys_skips_answered_and_retries_provider_failures(tmp_path):
    path = tmp_path / "results.jsonl"
    rows = [{"sample_id": "a", "strategy": "zero_shot", "answered": True, "ok": True},
            {"sample_id": "a", "strategy": "static_evidence", "answered": True, "ok": False},
            {"sample_id": "b", "strategy": "zero_shot", "answered": False, "ok": False}]
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    assert pilot.done_keys(path) == {("a", "zero_shot"), ("a", "static_evidence")}
    assert pilot.done_keys(tmp_path / "missing.jsonl") == set()


def test_summarize_uses_latest_record_per_request():
    base = {"ecosystem": "npm", "group": "datadog_malicious", "strategy": "zero_shot",
            "estimated_tokens": 1000, "latency_ms": 900, "retry_count": 0, "coverage": 0.5}
    records = [
        {**base, "sample_id": "a", "status": "error", "reason": "rate_limited", "ok": False,
         "input_tokens": None, "output_tokens": None},
        {**base, "sample_id": "a", "status": "malicious", "reason": None, "ok": True,
         "input_tokens": 800, "output_tokens": 100},
        {**base, "sample_id": "b", "status": "error", "reason": "invalid_output:not_json",
         "ok": False, "input_tokens": 600, "output_tokens": 50},
    ]
    result = pilot.summarize(records)["zero_shot"]
    assert result["requests"] == 2 and result["ok"] == 1
    assert result["errors"] == {"invalid_output:not_json": 1}
    assert result["input_tokens"]["sum"] == 1400
    assert result["status_by_group"] == {"npm/datadog_malicious": {"malicious": 1, "error": 1}}
