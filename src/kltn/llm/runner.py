"""Validate what the LLM answered and turn it into a prediction status.

The prompts ask for one JSON object. This module accepts only that object, checks every
field, and maps the outcome to the project's statuses. Rules of the project contract:
- malformed or unjustified output is an ``error``, never coerced to ``benign``;
- a provider failure is an ``error`` with the provider's error type as the reason;
- "uncertain" is ``inconclusive``;
- the model's self-reported confidence is not part of the format and is never used.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from kltn.contracts import PredictionStatus
from kltn.llm.client import LLMResult

ALLOWED_VERDICTS = ("malicious", "benign", "uncertain")
MAX_EVIDENCE = 20
MAX_PATH_CHARS = 300
MAX_TEXT_CHARS = 500
MAX_SUMMARY_CHARS = 1000
_FENCE = re.compile(r"\A```(?:json)?[ \t]*\n(.*)\n```\Z", re.DOTALL)


class InvalidAnswerError(Exception):
    """The model's text is not an acceptable answer; ``code`` says why."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class EvidenceItem:
    path: str
    line: int | None
    description: str


@dataclass(frozen=True)
class Answer:
    verdict: str
    evidence: tuple[EvidenceItem, ...]
    summary: str
    evidence_truncated: bool = False


@dataclass(frozen=True)
class Verdict:
    status: PredictionStatus
    reason: str | None
    answer: Answer | None


def _reject_constant(value: str):
    raise ValueError(f"invalid JSON constant {value}")


def parse_answer(text: str) -> Answer:
    """Parse one JSON object, optionally inside a single code fence, and validate it."""
    body = text.strip()
    fenced = _FENCE.match(body)
    if fenced:
        body = fenced.group(1).strip()
    try:
        data = json.loads(body, parse_constant=_reject_constant)
    except ValueError as exc:
        raise InvalidAnswerError("invalid_json", "answer is not a single JSON object") from exc
    if not isinstance(data, dict):
        raise InvalidAnswerError("not_an_object", "answer JSON is not an object")

    verdict = data.get("verdict")
    if verdict not in ALLOWED_VERDICTS:
        raise InvalidAnswerError("bad_verdict", f"verdict must be one of {ALLOWED_VERDICTS}")
    raw_evidence = data.get("evidence", [])
    if not isinstance(raw_evidence, list):
        raise InvalidAnswerError("bad_evidence", "evidence must be a list")
    items = tuple(_evidence_item(item) for item in raw_evidence[:MAX_EVIDENCE])
    if verdict == "malicious" and not items:
        raise InvalidAnswerError("malicious_without_evidence",
                            "a malicious verdict needs at least one evidence item")
    summary = data.get("summary", "")
    if not isinstance(summary, str):
        raise InvalidAnswerError("bad_summary", "summary must be a string")
    return Answer(verdict=verdict, evidence=items, summary=summary[:MAX_SUMMARY_CHARS],
                  evidence_truncated=len(raw_evidence) > MAX_EVIDENCE)


def _evidence_item(item: object) -> EvidenceItem:
    if not isinstance(item, dict):
        raise InvalidAnswerError("bad_evidence", "each evidence item must be an object")
    path = item.get("path")
    if not isinstance(path, str) or not path.strip() or len(path) > MAX_PATH_CHARS:
        raise InvalidAnswerError("bad_evidence", "evidence path must be a short non-empty string")
    line = item.get("line")
    if line is not None and (isinstance(line, bool) or not isinstance(line, int) or line < 1):
        raise InvalidAnswerError("bad_evidence", "evidence line must be a positive integer or null")
    description = item.get("description", "")
    if not isinstance(description, str):
        raise InvalidAnswerError("bad_evidence", "evidence description must be a string")
    return EvidenceItem(path=path.strip(), line=line, description=description[:MAX_TEXT_CHARS])


def interpret(result: LLMResult) -> Verdict:
    """Map one client result to a status. Anything doubtful stays out of ``benign``."""
    if not result.ok or result.text is None:
        reason = result.error["type"] if result.error else "no_answer"
        return Verdict(PredictionStatus.ERROR, reason, None)
    try:
        answer = parse_answer(result.text)
    except InvalidAnswerError as exc:
        return Verdict(PredictionStatus.ERROR, f"invalid_output:{exc.code}", None)
    if answer.verdict == "malicious":
        return Verdict(PredictionStatus.MALICIOUS, None, answer)
    if answer.verdict == "benign":
        return Verdict(PredictionStatus.BENIGN, None, answer)
    return Verdict(PredictionStatus.INCONCLUSIVE, "model_uncertain", answer)
