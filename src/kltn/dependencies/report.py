"""Join local dependency declarations with archived prediction records."""

import csv
import io
import json
import math
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from hashlib import sha256

from kltn.contracts import Ecosystem, PredictionStatus

from . import unique_json_fields

_MANIFEST_COLUMNS = ("sample_id", "ecosystem", "package", "version", "artifact_filename", "sha256")
_OUTCOME_FIELDS = ("method", "run_id", "status", "label", "score", "evidence", "error")
_DECISIVE = {PredictionStatus.BENIGN, PredictionStatus.MALICIOUS}
_SHA256 = re.compile(r"[a-fA-F0-9]{64}")


@dataclass(frozen=True)
class Artifact:
    sample_id: str
    artifact_filename: str
    sha256: str


def _identity(ecosystem: str, package: str, version: str) -> tuple[str, str, str]:
    if ecosystem == Ecosystem.PYPI:
        package = re.sub(r"[-_.]+", "-", package).lower()
    return ecosystem, package, version


def _artifacts(manifest: bytes) -> dict[tuple[str, str, str], list[Artifact]]:
    reader = csv.DictReader(io.StringIO(manifest.decode("utf-8-sig"), newline=""), strict=True)
    columns = reader.fieldnames or []
    if len(set(columns)) != len(columns) or not set(_MANIFEST_COLUMNS).issubset(columns):
        raise ValueError("Manifest must contain unique columns: " + ", ".join(_MANIFEST_COLUMNS))
    by_identity: dict[tuple[str, str, str], list[Artifact]] = {}
    sample_ids = set()
    for row in reader:
        sample_id, ecosystem, package, version, name, digest = (
            (row.get(column) or "").strip() for column in _MANIFEST_COLUMNS
        )
        if (
            None in row or not all((sample_id, package, version, name))
            or ecosystem not in (Ecosystem.NPM, Ecosystem.PYPI) or not _SHA256.fullmatch(digest)
        ):
            raise ValueError(f"Invalid archive metadata on manifest line {reader.line_num}.")
        if sample_id in sample_ids:
            raise ValueError(f"Duplicate sample_id on manifest line {reader.line_num}.")
        sample_ids.add(sample_id)
        target = Artifact(sample_id, name, digest.lower())
        by_identity.setdefault(_identity(ecosystem, package, version), []).append(target)
    return by_identity


def _reject_constant(value: str):
    raise ValueError(f"Invalid JSON constant {value}.")


def _finite_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("Prediction contains a non-finite number.")
    return parsed


def _predictions(lines: Iterable[str]) -> dict[str, dict]:
    predictions = {}
    for line_no, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line, object_pairs_hook=unique_json_fields,
                             parse_constant=_reject_constant, parse_float=_finite_float)
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"Invalid JSON on prediction line {line_no}.") from exc
        sample_id = row.get("sample_id") if isinstance(row, dict) else None
        if not isinstance(sample_id, str) or not sample_id.strip():
            raise ValueError(f"Missing sample_id on prediction line {line_no}.")
        if sample_id in predictions:
            raise ValueError(f"duplicate sample_id on prediction line {line_no}.")
        predictions[sample_id] = row
    return predictions


def _verdict(
    prediction: dict, manifest_sha256: str, identity: tuple[str, str, str], target: Artifact,
) -> dict:
    reported_hash = prediction.get("manifest_sha256")
    if reported_hash is not None and (
        not isinstance(reported_hash, str) or reported_hash.lower() != manifest_sha256
    ):
        return {"status": PredictionStatus.ERROR, "reason": "manifest_hash_mismatch"}
    archive_hashes = [prediction[key] for key in ("artifact_sha256", "sha256")
                      if prediction.get(key) is not None]
    if any(not isinstance(value, str) or value.lower() != target.sha256 for value in archive_hashes):
        return {"status": PredictionStatus.ERROR, "reason": "artifact_hash_mismatch"}
    supplied_identity = tuple(
        prediction[key] if prediction.get(key) is not None else fallback
        for key, fallback in zip(("ecosystem", "package", "version"), identity, strict=True)
    )
    if (
        any(not isinstance(value, str) for value in supplied_identity)
        or _identity(*supplied_identity) != identity
        or prediction.get("artifact_filename") not in (None, target.artifact_filename)
    ):
        return {"status": PredictionStatus.ERROR, "reason": "artifact_identity_mismatch"}
    try:
        status = PredictionStatus(prediction.get("status"))
    except ValueError:
        return {"status": PredictionStatus.ERROR, "reason": "invalid_prediction"}
    label = prediction.get("label")
    evidence = prediction.get("evidence", [])
    if (label is not None and (status not in _DECISIVE or label != status)) or (
        not isinstance(evidence, list) or any(not isinstance(item, dict) for item in evidence)
    ):
        return {"status": PredictionStatus.ERROR, "reason": "invalid_prediction"}
    if status in _DECISIVE:
        if not all(isinstance(prediction.get(key), str) and prediction[key].strip()
                   for key in ("method", "run_id")):
            return {"status": PredictionStatus.ERROR, "reason": "missing_run_provenance"}
        if reported_hash is None and not archive_hashes:
            return {"status": PredictionStatus.INCONCLUSIVE, "reason": "unbound_prediction"}
    return {
        "status": status,
        "prediction": {key: prediction[key] for key in _OUTCOME_FIELDS if key in prediction},
    }


def report_dependencies(
    dependencies: list[dict], manifest: bytes, prediction_lines: Iterable[str],
) -> tuple[dict, int]:
    artifacts = _artifacts(manifest)
    predictions = _predictions(prediction_lines)
    digest = sha256(manifest).hexdigest()
    rows = []
    sample_ids = set()
    for entry in dependencies:
        if entry["status"] == PredictionStatus.UNSUPPORTED:
            rows.append(entry)
            continue
        identity = _identity(entry["ecosystem"], entry["package"], entry["version"])
        targets = artifacts.get(identity, [])
        if len(targets) != 1:
            rows.append({
                **entry, "status": PredictionStatus.INCONCLUSIVE,
                "reason": "ambiguous_artifact" if targets else "missing_artifact",
            })
            continue
        target, = targets
        sample_ids.add(target.sample_id)
        prediction = predictions.get(target.sample_id)
        verdict = (
            {"status": PredictionStatus.INCONCLUSIVE, "reason": "missing_prediction"}
            if prediction is None else _verdict(prediction, digest, identity, target)
        )
        rows.append({**entry, **asdict(target), **verdict})

    counts = Counter(row["status"] for row in rows)
    complete = bool(rows) and counts.keys() <= _DECISIVE
    exit_code = 1 if counts[PredictionStatus.MALICIOUS] else (0 if complete else 2)
    report = {
        "mode": "saved_predictions",
        "status": "complete" if complete else "incomplete",
        "manifest_sha256": digest,
        "summary": {
            "declared_entries": len(rows),
            "unique_matched_samples": len(sample_ids),
            "by_status": {status.value: counts[status] for status in PredictionStatus},
        },
        "dependencies": rows,
    }
    return report, exit_code
