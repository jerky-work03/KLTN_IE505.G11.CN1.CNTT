import json

import pytest

from kltn.contracts import PredictionStatus
from kltn.llm.client import LLMResult
from kltn.llm.runner import InvalidAnswerError, interpret, parse_answer

GOOD = {"verdict": "malicious",
        "evidence": [{"path": "index.js", "line": 3, "description": "sends env to a host"}],
        "summary": "Exfiltrates environment variables."}


def _result(text, ok=True, error=None):
    return LLMResult(ok=ok, text=text, model="m", prompt_sha256="0" * 64, input_tokens=1,
                     output_tokens=1, latency_ms=1, retry_count=0, cost_usd=None, error=error)


def _code(text):
    with pytest.raises(InvalidAnswerError) as info:
        parse_answer(text)
    return info.value.code


def test_valid_answer_and_code_fence_are_accepted():
    answer = parse_answer(json.dumps(GOOD))
    assert answer.verdict == "malicious" and answer.evidence[0].line == 3
    fenced = parse_answer("```json\n" + json.dumps(GOOD) + "\n```")
    assert fenced == answer


def test_text_around_the_json_is_rejected():
    assert _code("Sure! " + json.dumps(GOOD)) == "invalid_json"
    assert _code(json.dumps(GOOD) + "\nHope this helps") == "invalid_json"
    assert _code(json.dumps(GOOD) + json.dumps(GOOD)) == "invalid_json"
    assert _code("[]") == "not_an_object"
    assert _code("{\"verdict\": NaN}") == "invalid_json"


def test_verdict_must_be_one_of_the_allowed_values():
    assert _code(json.dumps({"verdict": "safe"})) == "bad_verdict"
    assert _code(json.dumps({"verdict": "MALICIOUS"})) == "bad_verdict"
    assert _code(json.dumps({})) == "bad_verdict"


def test_malicious_needs_evidence_but_benign_does_not():
    assert _code(json.dumps({"verdict": "malicious", "evidence": []})) == (
        "malicious_without_evidence")
    assert parse_answer(json.dumps({"verdict": "benign"})).evidence == ()


@pytest.mark.parametrize("item", [
    "index.js", {"line": 1}, {"path": ""}, {"path": "a.js", "line": 0},
    {"path": "a.js", "line": True}, {"path": "a.js", "line": "3"},
    {"path": "a.js", "description": 5}])
def test_bad_evidence_items_are_rejected(item):
    assert _code(json.dumps({"verdict": "malicious", "evidence": [item]})) == "bad_evidence"


def test_long_evidence_is_cut_and_flagged_and_confidence_is_ignored():
    many = [{"path": f"f{i}.js", "line": 1, "description": "x"} for i in range(25)]
    answer = parse_answer(json.dumps({"verdict": "malicious", "evidence": many,
                                      "confidence": 0.99, "summary": "s" * 5000}))
    assert len(answer.evidence) == 20 and answer.evidence_truncated
    assert len(answer.summary) == 1000 and not hasattr(answer, "confidence")


def test_interpret_maps_every_outcome_and_never_guesses_benign():
    assert interpret(_result(json.dumps(GOOD))).status == PredictionStatus.MALICIOUS
    assert interpret(_result('{"verdict": "benign"}')).status == PredictionStatus.BENIGN
    unsure = interpret(_result('{"verdict": "uncertain"}'))
    assert unsure.status == PredictionStatus.INCONCLUSIVE and unsure.reason == "model_uncertain"
    broken = interpret(_result("I think it is fine"))
    assert broken.status == PredictionStatus.ERROR
    assert broken.reason == "invalid_output:invalid_json"
    failed = interpret(_result(None, ok=False, error={"type": "timeout", "message": "x"}))
    assert failed.status == PredictionStatus.ERROR and failed.reason == "timeout"
    assert failed.answer is None
