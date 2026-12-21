"""Hybrid routing and decision rules (task #49). No model, archive or API is used."""

import json
import math
from pathlib import Path

import pytest

from kltn.contracts import PredictionStatus
from kltn.hybrid.pipeline import (
    ConfigNotReady,
    HybridConfig,
    LLMOutcome,
    decide,
    load_config,
    needs_llm,
    route,
    routing_curve,
    run_pipeline,
    summarize,
)
from kltn.llm.client import LLMResult
from kltn.llm.runner import interpret

ROOT = Path(__file__).resolve().parents[2]
CFG = HybridConfig(threshold=0.3, below_threshold_rule="benign",
                   llm_failure_status="inconclusive", ml_failure_rule="route_to_llm")


def _ml(sample_id, score, status="benign", latency=5):
    return {"sample_id": sample_id, "method": "xgboost", "run_id": "ml-1", "status": status,
            "score": score, "latency_ms": latency}


def _llm(status, reason=None, **kwargs):
    return LLMOutcome(status=PredictionStatus(status), reason=reason, latency_ms=900,
                      input_tokens=1000, output_tokens=100, **kwargs)


# --- configuration -------------------------------------------------------------------------

def test_config_rejects_bad_values():
    for kwargs in ({"threshold": 1.5}, {"threshold": math.nan}, {"threshold": True},
                   {"below_threshold_rule": "malicious"}, {"llm_failure_status": "benign"},
                   {"ml_failure_rule": "benign"}):
        args = {"threshold": 0.3, "below_threshold_rule": "benign",
                "llm_failure_status": "error", "ml_failure_rule": "error", **kwargs}
        with pytest.raises(ValueError):
            HybridConfig(**args)


def test_config_name_records_every_rule():
    assert CFG.name == ("ml_score>=0.3;below=benign;llm_failure=inconclusive;"
                        "ml_failure=route_to_llm")


def test_unselected_config_does_not_run(tmp_path):
    path = tmp_path / "hybrid.toml"
    path.write_text('threshold = "UNSELECTED"\n', encoding="utf-8")
    with pytest.raises(ConfigNotReady, match="threshold"):
        load_config(path)


def test_repo_config_matches_the_decision_made_on_validation():
    decision = json.loads((ROOT / "results/screening_threshold.json").read_text("utf-8"))
    config = load_config(ROOT / "configs/experiments/hybrid.toml")
    assert config == HybridConfig(**{name: decision[name] for name in (
        "threshold", "below_threshold_rule", "llm_failure_status", "ml_failure_rule")})


def test_load_config_reads_selected_values(tmp_path):
    path = tmp_path / "hybrid.toml"
    path.write_text('threshold = 0.25\nbelow_threshold_rule = "inconclusive"\n'
                    'llm_failure_status = "error"\nml_failure_rule = "error"\n',
                    encoding="utf-8")
    assert load_config(path) == HybridConfig(0.25, "inconclusive", "error", "error")
    path.write_text('threshold = 2\nbelow_threshold_rule = "benign"\n'
                    'llm_failure_status = "error"\nml_failure_rule = "error"\n',
                    encoding="utf-8")
    with pytest.raises(ConfigNotReady):
        load_config(path)


# --- routing -------------------------------------------------------------------------------

def test_score_equal_to_threshold_goes_to_llm():
    assert route(_ml("a", 0.3), CFG) == "llm"
    assert route(_ml("a", 0.29), CFG) == "below_threshold"


def test_ml_failures_are_never_below_threshold():
    for prediction in (_ml("a", None), _ml("a", 0.9, status="error"), _ml("a", math.nan),
                       _ml("a", 1.7), _ml("a", True), _ml("a", 0.1, status="unsupported")):
        assert route(prediction, CFG) == "ml_failure"


def test_ml_failure_rule_decides_whether_llm_is_called():
    failed = _ml("a", None, status="error")
    assert needs_llm(failed, CFG)
    keep = HybridConfig(0.3, "benign", "inconclusive", "error")
    assert not needs_llm(failed, keep)
    result = decide(failed, keep, None, "run-1")
    assert (result["status"], result["reason"], result["stage"]) == ("error", "ml_failure", "ml")


# --- decisions -----------------------------------------------------------------------------

def test_below_threshold_follows_the_published_rule():
    benign = decide(_ml("a", 0.1), CFG, None, "run-1")
    assert (benign["status"], benign["label"], benign["reason"]) == ("benign", "benign", None)
    strict = HybridConfig(0.3, "inconclusive", "inconclusive", "error")
    held = decide(_ml("a", 0.1), strict, None, "run-1")
    assert (held["status"], held["label"], held["reason"]) == \
        ("inconclusive", None, "below_threshold")


def test_llm_verdicts_pass_through():
    for status in ("malicious", "benign"):
        result = decide(_ml("a", 0.8), CFG, _llm(status), "run-1")
        assert result["status"] == status and result["stage"] == "llm"
    uncertain = decide(_ml("a", 0.8), CFG, _llm("inconclusive", "model_uncertain"), "run-1")
    assert (uncertain["status"], uncertain["reason"]) == ("inconclusive", "model_uncertain")


def test_llm_failure_never_becomes_benign():
    for failure_status in ("inconclusive", "error"):
        config = HybridConfig(0.3, "benign", failure_status, "error")
        result = decide(_ml("a", 0.8), config, _llm("error", "rate_limited"), "run-1")
        assert result["status"] == failure_status
        assert result["label"] is None
        assert result["reason"] == "llm_failure:rate_limited"


def test_decide_rejects_missing_or_unexpected_llm_outcome():
    with pytest.raises(ValueError, match="no outcome"):
        decide(_ml("a", 0.8), CFG, None, "run-1")
    with pytest.raises(ValueError, match="not routed"):
        decide(_ml("a", 0.1), CFG, _llm("benign"), "run-1")


def test_prediction_keeps_trace_and_cost():
    evidence = ({"path": "index.js", "line": 3, "description": "sends env to host"},)
    result = decide(_ml("a", 0.8), CFG, _llm("malicious", evidence=evidence, retry_count=1,
                                              cost_usd=0.002), "run-7")
    assert result["method"] == "hybrid" and result["run_id"] == "run-7"
    assert result["decision_rule"] == CFG.name and result["ml_run_id"] == "ml-1"
    assert result["score"] == 0.8 and result["route"] == "llm" and result["routed_to_llm"]
    assert result["evidence"] == [dict(evidence[0])]
    assert result["latency_ms"] == 905
    assert (result["input_tokens"], result["output_tokens"], result["retry_count"],
            result["cost_usd"]) == (1000, 100, 1, 0.002)


def test_llm_outcome_from_client_result():
    text = ('{"verdict": "malicious", "evidence": [{"path": "setup.py", "line": 4, '
            '"description": "downloads and runs code"}], "summary": "x"}')
    result = LLMResult(ok=True, text=text, model="m", prompt_sha256="0" * 64,
                       input_tokens=500, output_tokens=60, latency_ms=700, retry_count=2,
                       cost_usd=None, error=None)
    outcome = LLMOutcome.from_result(result, interpret(result))
    assert outcome.status == PredictionStatus.MALICIOUS
    assert outcome.evidence == ({"path": "setup.py", "line": 4,
                                 "description": "downloads and runs code"},)
    assert (outcome.input_tokens, outcome.retry_count, outcome.latency_ms) == (500, 2, 700)


# --- whole pipeline ------------------------------------------------------------------------

def test_run_pipeline_calls_llm_only_for_routed_packages():
    calls = []

    def call_llm(prediction):
        calls.append(prediction["sample_id"])
        return _llm("malicious")

    ml = [_ml("low", 0.1), _ml("high", 0.9), _ml("broken", None, status="error")]
    predictions = run_pipeline(ml, CFG, call_llm, "run-1")
    assert calls == ["high", "broken"]
    assert [p["sample_id"] for p in predictions] == ["low", "high", "broken"]
    with pytest.raises(ValueError, match="duplicate"):
        run_pipeline([_ml("a", 0.1), _ml("a", 0.2)], CFG, call_llm, "run-1")


def test_summarize_counts_every_missed_malicious_package():
    outcomes = {"m_high": _llm("malicious"), "m_llm_benign": _llm("benign"),
                "m_llm_fail": _llm("error", "timeout"), "b_high": _llm("malicious")}
    ml = [_ml("m_high", 0.9), _ml("m_low", 0.1), _ml("m_llm_benign", 0.5),
          _ml("m_llm_fail", 0.6), _ml("b_low", 0.05), _ml("b_high", 0.7), _ml("u", 0.01)]
    labels = {"m_high": "malicious", "m_low": "malicious", "m_llm_benign": "malicious",
              "m_llm_fail": "malicious", "b_low": "benign", "b_high": "benign", "u": "unknown"}
    predictions = run_pipeline(ml, CFG, lambda p: outcomes[p["sample_id"]], "run-1")
    summary = summarize(predictions, labels)
    assert summary["routed_to_llm"] == 4
    assert summary["llm_call_rate"] == round(4 / 7, 4)
    assert summary["labeled"] == {"malicious": 4, "benign": 2, "unlabeled": 1}
    assert summary["recall"] == 0.25
    assert summary["fpr"] == 0.5
    assert summary["precision"] == 0.5
    assert summary["f1"] == round(2 / 6, 4)
    held = decide(_ml("b_fail", 0.9), CFG, _llm("error", "timeout"), "run-1")
    with_failure = summarize([*predictions, held], {**labels, "b_fail": "benign"})
    assert (with_failure["fpr"], with_failure["benign_undecided"]) == (0.5, 1)
    assert summary["coverage"] == round(6 / 7, 4)
    assert summary["missed_malicious"] == {"below_threshold": 1, "ml_failure_not_routed": 0,
                                           "llm_benign": 1, "llm_undecided": 1}
    assert summary["input_tokens"] == 4000


def test_routing_curve_reports_recall_ceiling_and_failures():
    ml = [_ml("m1", 0.9), _ml("m2", 0.4), _ml("b1", 0.5), _ml("b2", 0.1),
          _ml("x", None, status="error")]
    labels = {"m1": "malicious", "m2": "malicious", "b1": "benign", "b2": "benign",
              "x": "malicious"}
    rows = routing_curve(ml, labels, [0.5, 0.3, 0.5])
    assert [r["threshold"] for r in rows] == [0.3, 0.5]
    low, high = rows
    assert (low["routed"], low["malicious_routed_share"], low["benign_routed_share"]) == \
        (3, round(2 / 3, 4), 0.5)
    assert (high["routed"], high["malicious_routed_share"], high["ml_failures"]) == \
        (2, round(1 / 3, 4), 1)
