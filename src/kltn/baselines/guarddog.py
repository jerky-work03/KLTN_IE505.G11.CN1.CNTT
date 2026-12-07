"""Read GuardDog batch-run predictions and turn them into project predictions.

The batch scan (scripts/guarddog/batch_driver.py) stores GuardDog's raw risk label and
score for every sample and leaves ``status`` as ``inconclusive``: GuardDog has no binary
decision of its own. This module applies an explicit, recorded decision rule afterwards,
so the rule can be chosen on validation data without rescanning.

Rules of the project contract that this module enforces:
- a scan error is always ``error``, never ``benign``;
- without a decision rule every completed scan stays ``inconclusive``;
- an unknown or missing risk label is ``inconclusive`` rather than a guess;
- source labels (``source_label``) are never read when deciding the prediction.
"""

from __future__ import annotations

import json
import math
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from kltn.contracts import Ecosystem, PredictionStatus

METHOD = "guarddog"

# GuardDog 3.2.0 risk labels, from least to most severe.
RISK_ORDER = ("no_risks_detected", "low", "suspicious", "high_risk")

_REQUIRED = ("sample_id", "ecosystem", "package", "version", "sha256", "run_id",
             "scanner_status")
_COPIED = ("ecosystem", "package", "version", "method_version", "run_id", "score",
           "risk_label", "threat_findings", "capability_findings", "coverage", "latency_ms",
           "input_tokens", "output_tokens", "retry_count", "error", "raw_result")


@dataclass(frozen=True)
class DecisionRule:
    """Predict ``malicious`` when the risk label reaches ``min_risk_label``.

    Samples whose label is below the threshold become ``benign``. The rule must be chosen
    on train/validation data; its name is written into every prediction.
    """

    min_risk_label: str

    def __post_init__(self) -> None:
        if self.min_risk_label not in RISK_ORDER[1:]:
            raise ValueError(
                f"min_risk_label must be one of {RISK_ORDER[1:]}, got {self.min_risk_label!r}")

    @property
    def name(self) -> str:
        return f"risk_label>={self.min_risk_label}"

    def is_malicious(self, risk_label: str) -> bool:
        return RISK_ORDER.index(risk_label) >= RISK_ORDER.index(self.min_risk_label)


def read_run_records(run_dir: Path) -> list[dict]:
    """Read every ``batches/batch-*/predictions.jsonl`` of a run, ordered by job index."""
    files = sorted((run_dir / "batches").glob("batch-*/predictions.jsonl"))
    if not files:
        raise FileNotFoundError(f"no predictions.jsonl under {run_dir / 'batches'}")
    records: list[dict] = []
    for path in files:
        with path.open(encoding="utf-8") as stream:
            records.extend(_parse_lines(stream, path.name))
    seen: set[str] = set()
    for record in records:
        if record["sample_id"] in seen:
            raise ValueError(f"duplicate sample_id {record['sample_id']!r}")
        seen.add(record["sample_id"])
    records.sort(key=lambda r: r.get("index", 0))
    return records


def _parse_lines(lines: Iterable[str], source: str) -> Iterator[dict]:
    for line_no, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line, parse_constant=_reject_constant)
        except ValueError as exc:
            raise ValueError(f"invalid JSON in {source} line {line_no}") from exc
        if not isinstance(record, dict):
            raise TypeError(f"{source} line {line_no} is not an object")
        missing = [key for key in _REQUIRED if not record.get(key)]
        if missing:
            raise ValueError(f"{source} line {line_no} lacks {', '.join(missing)}")
        if record.get("method", METHOD) != METHOD:
            raise ValueError(f"{source} line {line_no} is not a GuardDog record")
        Ecosystem(record["ecosystem"])
        yield record


def _reject_constant(value: str):
    raise ValueError(f"invalid JSON constant {value}")


def to_prediction(record: dict, rule: DecisionRule | None = None) -> dict:
    """Convert one batch record into a project prediction under ``rule``."""
    prediction = {"sample_id": record["sample_id"], "method": METHOD,
                  "artifact_sha256": record["sha256"].lower()}
    prediction.update({key: record[key] for key in _COPIED if key in record})
    prediction["evidence"] = [item for item in record.get("evidence") or []
                              if isinstance(item, dict)]
    prediction["decision_rule"] = rule.name if rule else None
    score = record.get("score")
    if isinstance(score, float) and not math.isfinite(score):
        prediction["score"] = None

    risk_label = record.get("risk_label")
    if record["scanner_status"] != "completed":
        status, reason = PredictionStatus.ERROR, "scan_error"
    elif rule is None:
        status, reason = PredictionStatus.INCONCLUSIVE, "decision_rule_unselected"
    elif risk_label not in RISK_ORDER:
        status, reason = PredictionStatus.INCONCLUSIVE, "unknown_risk_label"
    elif rule.is_malicious(risk_label):
        status, reason = PredictionStatus.MALICIOUS, None
    else:
        status, reason = PredictionStatus.BENIGN, None
    prediction["status"] = str(status)
    prediction["label"] = str(status) if status in (PredictionStatus.MALICIOUS,
                                                    PredictionStatus.BENIGN) else None
    prediction["reason"] = reason
    return prediction


def export_predictions(run_dir: Path, output: Path, rule: DecisionRule | None = None) -> dict:
    """Write one prediction per sample to ``output`` (JSONL) and return status counts."""
    counts: dict[str, int] = {}
    output.parent.mkdir(parents=True, exist_ok=True)
    temp = output.with_name(output.name + ".tmp")
    with temp.open("w", encoding="utf-8", newline="\n") as stream:
        for record in read_run_records(run_dir):
            prediction = to_prediction(record, rule)
            counts[prediction["status"]] = counts.get(prediction["status"], 0) + 1
            stream.write(json.dumps(prediction, ensure_ascii=False) + "\n")
    temp.replace(output)
    return counts
