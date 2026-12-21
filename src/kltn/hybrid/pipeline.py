"""ML screening, LLM routing and explicit decision rules (task #49).

The ML model scores every package; a package whose score reaches the threshold goes to the
LLM, every other package is decided by a published rule. This module only applies a
configuration: the threshold and the rules are chosen on train/validation data (task #48)
and written to ``configs/experiments/hybrid.toml``, never set here.

Rules of the project contract that this module enforces (Ke_hoach_KLTN.md, section 3.4):
- a score equal to the threshold is routed to the LLM ("đạt ngưỡng");
- a package below the threshold gets the configured rule, and a malicious package decided
  there still counts as missed when recall is computed;
- an LLM failure (provider error, invalid output) becomes ``inconclusive`` or ``error`` as
  configured, never ``benign``; an LLM ``uncertain`` answer stays ``inconclusive``;
- an ML failure (error status or no usable score) is routed to the LLM or kept as
  ``error`` as configured, never decided by the below-threshold rule;
- the LLM's self-reported confidence is not used, and source labels are read only by the
  summary functions, never when deciding.
"""

from __future__ import annotations

import math
import tomllib
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from kltn.contracts import Label, PredictionStatus
from kltn.llm.client import LLMResult
from kltn.llm.runner import Verdict

METHOD = "hybrid"
UNSELECTED = "UNSELECTED"
BELOW_THRESHOLD_RULES = ("benign", "inconclusive")
LLM_FAILURE_STATUSES = ("inconclusive", "error")
ML_FAILURE_RULES = ("route_to_llm", "error")

ROUTE_LLM = "llm"
ROUTE_BELOW = "below_threshold"
ROUTE_ML_FAILURE = "ml_failure"

_DECIDED = (PredictionStatus.MALICIOUS, PredictionStatus.BENIGN)


class ConfigNotReady(ValueError):
    """The hybrid configuration still has unselected or invalid fields."""


@dataclass(frozen=True)
class HybridConfig:
    threshold: float
    below_threshold_rule: str
    llm_failure_status: str
    ml_failure_rule: str

    def __post_init__(self) -> None:
        if isinstance(self.threshold, bool) or not isinstance(self.threshold, int | float) \
                or not math.isfinite(self.threshold) or not 0.0 <= self.threshold <= 1.0:
            raise ValueError("threshold must be a number between 0 and 1")
        _check_choice("below_threshold_rule", self.below_threshold_rule,
                      BELOW_THRESHOLD_RULES)
        _check_choice("llm_failure_status", self.llm_failure_status, LLM_FAILURE_STATUSES)
        _check_choice("ml_failure_rule", self.ml_failure_rule, ML_FAILURE_RULES)

    @property
    def name(self) -> str:
        """Written into every prediction so a result can be traced to its rule."""
        return (f"ml_score>={self.threshold:g};below={self.below_threshold_rule};"
                f"llm_failure={self.llm_failure_status};ml_failure={self.ml_failure_rule}")


def _check_choice(field: str, value: object, allowed: tuple[str, ...]) -> None:
    if value not in allowed:
        raise ValueError(f"{field} must be one of {allowed}, got {value!r}")


def load_config(path: Path) -> HybridConfig:
    """Read ``hybrid.toml``. Raise ``ConfigNotReady`` while any rule is still unselected."""
    with path.open("rb") as source:
        data = tomllib.load(source)
    fields = ("threshold", "below_threshold_rule", "llm_failure_status", "ml_failure_rule")
    pending = [name for name in fields if data.get(name, UNSELECTED) == UNSELECTED]
    if pending:
        raise ConfigNotReady(f"{path.name}: unselected {', '.join(pending)}; choose them on "
                             "validation data first")
    try:
        return HybridConfig(**{name: data[name] for name in fields})
    except ValueError as exc:
        raise ConfigNotReady(f"{path.name}: {exc}") from None


@dataclass(frozen=True)
class LLMOutcome:
    """What the hybrid needs from one LLM call: status, evidence and its cost."""

    status: PredictionStatus
    reason: str | None = None
    evidence: tuple[dict, ...] = ()
    latency_ms: int | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    retry_count: int = 0
    cost_usd: float | None = None

    @classmethod
    def from_result(cls, result: LLMResult, verdict: Verdict) -> LLMOutcome:
        evidence: tuple[dict, ...] = ()
        if verdict.answer is not None:
            evidence = tuple({"path": item.path, "line": item.line,
                              "description": item.description}
                             for item in verdict.answer.evidence)
        return cls(status=verdict.status, reason=verdict.reason, evidence=evidence,
                   latency_ms=result.latency_ms, input_tokens=result.input_tokens,
                   output_tokens=result.output_tokens, retry_count=result.retry_count,
                   cost_usd=result.cost_usd)


def ml_score(ml_prediction: Mapping) -> float | None:
    """The usable ML score, or None when the ML stage failed for this package."""
    if ml_prediction.get("status") in (PredictionStatus.ERROR, PredictionStatus.UNSUPPORTED):
        return None
    score = ml_prediction.get("score")
    if isinstance(score, bool) or not isinstance(score, int | float):
        return None
    if not math.isfinite(score) or not 0.0 <= score <= 1.0:
        return None
    return float(score)


def route(ml_prediction: Mapping, config: HybridConfig) -> str:
    score = ml_score(ml_prediction)
    if score is None:
        return ROUTE_ML_FAILURE
    return ROUTE_LLM if score >= config.threshold else ROUTE_BELOW


def needs_llm(ml_prediction: Mapping, config: HybridConfig) -> bool:
    branch = route(ml_prediction, config)
    return branch == ROUTE_LLM or (branch == ROUTE_ML_FAILURE
                                   and config.ml_failure_rule == "route_to_llm")


def decide(ml_prediction: Mapping, config: HybridConfig, llm: LLMOutcome | None,
           run_id: str) -> dict:
    """Combine one ML prediction and, when routed, its LLM outcome into a prediction."""
    branch = route(ml_prediction, config)
    routed = needs_llm(ml_prediction, config)
    if routed and llm is None:
        raise ValueError(f"{ml_prediction['sample_id']}: routed to the LLM but no outcome given")
    if not routed and llm is not None:
        raise ValueError(f"{ml_prediction['sample_id']}: LLM outcome given for a package "
                         "that is not routed")

    if routed:
        status, reason = _from_llm(llm, config)
    elif branch == ROUTE_BELOW:
        status = PredictionStatus(config.below_threshold_rule)
        reason = None if status == PredictionStatus.BENIGN else "below_threshold"
    else:
        status, reason = PredictionStatus.ERROR, "ml_failure"

    ml_latency = ml_prediction.get("latency_ms")
    llm_latency = llm.latency_ms if llm else None
    latencies = [v for v in (ml_latency, llm_latency) if isinstance(v, int)]
    return {
        "sample_id": ml_prediction["sample_id"],
        "method": METHOD,
        "run_id": run_id,
        "decision_rule": config.name,
        "status": str(status),
        "label": str(status) if status in _DECIDED else None,
        "reason": reason,
        "score": ml_score(ml_prediction),
        "route": branch,
        "routed_to_llm": routed,
        "stage": "llm" if routed else "ml",
        "ml_run_id": ml_prediction.get("run_id"),
        "ml_status": ml_prediction.get("status"),
        "llm_status": str(llm.status) if llm else None,
        "llm_reason": llm.reason if llm else None,
        "evidence": [dict(item) for item in llm.evidence] if llm else [],
        "latency_ms": sum(latencies) if latencies else None,
        "input_tokens": llm.input_tokens if llm else None,
        "output_tokens": llm.output_tokens if llm else None,
        "retry_count": llm.retry_count if llm else 0,
        "cost_usd": llm.cost_usd if llm else None,
    }


def _from_llm(llm: LLMOutcome, config: HybridConfig) -> tuple[PredictionStatus, str | None]:
    if llm.status in _DECIDED:
        return llm.status, None
    if llm.status == PredictionStatus.INCONCLUSIVE:
        return PredictionStatus.INCONCLUSIVE, llm.reason or "llm_inconclusive"
    return (PredictionStatus(config.llm_failure_status),
            f"llm_failure:{llm.reason or llm.status}")


def run_pipeline(ml_predictions: Iterable[Mapping], config: HybridConfig,
                 call_llm: Callable[[Mapping], LLMOutcome], run_id: str) -> list[dict]:
    """Decide every package, calling the LLM only for the routed ones, in input order."""
    seen: set[str] = set()
    predictions = []
    for ml_prediction in ml_predictions:
        sample_id = ml_prediction["sample_id"]
        if sample_id in seen:
            raise ValueError(f"duplicate sample_id {sample_id}")
        seen.add(sample_id)
        llm = call_llm(ml_prediction) if needs_llm(ml_prediction, config) else None
        predictions.append(decide(ml_prediction, config, llm, run_id))
    return predictions


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def summarize(predictions: Sequence[Mapping], labels: Mapping[str, str]) -> dict:
    """Whole-pipeline numbers; undecided or skipped malicious packages count as missed.

    Undecided benign packages are left out of FPR and counted in ``benign_undecided``, the same
    convention as the GuardDog and ML comparisons.

    ``labels`` maps sample_id to the evaluation label. Packages with an unknown or missing
    label are counted but left out of recall, FPR and precision.
    """
    total = len(predictions)
    routed = [p for p in predictions if p["routed_to_llm"]]
    decided = [p for p in predictions if p["status"] in _DECIDED]
    malicious = [p for p in predictions if labels.get(p["sample_id"]) == Label.MALICIOUS]
    benign = [p for p in predictions if labels.get(p["sample_id"]) == Label.BENIGN]
    detected = [p for p in malicious if p["status"] == PredictionStatus.MALICIOUS]
    false_pos = [p for p in benign if p["status"] == PredictionStatus.MALICIOUS]
    true_neg = [p for p in benign if p["status"] == PredictionStatus.BENIGN]
    flagged = [p for p in predictions if p["status"] == PredictionStatus.MALICIOUS
               and labels.get(p["sample_id"]) in (Label.MALICIOUS, Label.BENIGN)]
    missed = [p for p in malicious if p["status"] != PredictionStatus.MALICIOUS]
    return {
        "samples": total,
        "status": dict(Counter(p["status"] for p in predictions)),
        "routed_to_llm": len(routed),
        "llm_call_rate": _ratio(len(routed), total),
        "coverage": _ratio(len(decided), total),
        "labeled": {"malicious": len(malicious), "benign": len(benign),
                    "unlabeled": total - len(malicious) - len(benign)},
        "recall": _ratio(len(detected), len(malicious)),
        "fpr": _ratio(len(false_pos), len(false_pos) + len(true_neg)),
        "benign_undecided": len(benign) - len(false_pos) - len(true_neg),
        "precision": _ratio(len(detected), len(flagged)),
        "f1": _ratio(2 * len(detected), len(flagged) + len(malicious)),
        "missed_malicious": {
            "below_threshold": sum(1 for p in missed if p["route"] == ROUTE_BELOW),
            "ml_failure_not_routed": sum(1 for p in missed if p["route"] == ROUTE_ML_FAILURE
                                         and not p["routed_to_llm"]),
            "llm_benign": sum(1 for p in missed if p["routed_to_llm"]
                              and p["status"] == PredictionStatus.BENIGN),
            "llm_undecided": sum(1 for p in missed if p["routed_to_llm"]
                                 and p["status"] not in _DECIDED),
        },
        "input_tokens": sum(p["input_tokens"] or 0 for p in predictions),
        "output_tokens": sum(p["output_tokens"] or 0 for p in predictions),
        "cost_usd": round(sum(p["cost_usd"] or 0.0 for p in predictions), 6),
    }


def routing_curve(ml_predictions: Sequence[Mapping], labels: Mapping[str, str],
                  thresholds: Iterable[float]) -> list[dict]:
    """How many packages and malicious packages each threshold sends to the LLM.

    For validation data only (task #48). ``malicious_routed_share`` is the best recall the
    hybrid can reach at that threshold, since the LLM never sees packages below it. Packages
    without a usable ML score are counted apart, because their route depends on
    ``ml_failure_rule`` and not on the threshold.
    """
    scored = [(ml_score(p), labels.get(p["sample_id"])) for p in ml_predictions]
    usable = [(score, label) for score, label in scored if score is not None]
    failures = len(scored) - len(usable)
    n_mal = sum(1 for _, label in scored if label == Label.MALICIOUS)
    n_ben = sum(1 for _, label in scored if label == Label.BENIGN)
    rows = []
    for threshold in sorted(set(thresholds)):
        above = [label for score, label in usable if score >= threshold]
        mal = sum(1 for label in above if label == Label.MALICIOUS)
        ben = sum(1 for label in above if label == Label.BENIGN)
        rows.append({"threshold": threshold, "routed": len(above),
                     "routed_share": _ratio(len(above), len(scored)),
                     "malicious_routed_share": _ratio(mal, n_mal),
                     "benign_routed_share": _ratio(ben, n_ben),
                     "ml_failures": failures})
    return rows
