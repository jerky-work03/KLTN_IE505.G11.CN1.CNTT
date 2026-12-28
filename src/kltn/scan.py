"""Scan the packages of a project: download, read statically, ML screening, LLM, report (T62).

The decision is the published hybrid rule (``kltn.hybrid.pipeline.decide``); this module adds no
threshold or rule. It never installs, imports or runs a package, and keeps archives in memory.
A package that could not be checked completely is reported as such, never as benign.
"""

from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

from kltn.contracts import PredictionStatus
from kltn.data.archive import ArchiveContent, read_archive_bytes
from kltn.dependencies.fetch import FetchError, PackageFile, fetch, read_local
from kltn.features.extractor import FeatureResult, extract_features
from kltn.hybrid.pipeline import ROUTE_BELOW, HybridConfig, LLMOutcome, decide, needs_llm
from kltn.llm.client import ClientConfig, LLMClient, Pricing, Transport
from kltn.llm.prompts import build_prompt
from kltn.llm.runner import interpret
from kltn.llm.selector import SELECTOR_VERSION, SelectorConfig, select_files

METHOD_NOTE = "Research prototype: a benign result is not proof that a package is safe."
STATIC_EVIDENCE_LIMIT = 5
STOP_REASONS = ("rate_limited", "budget_exceeded")
PROMPTS = ("zero_shot", "static_evidence")  # few_shot needs examples, which the CLI has not

Score = Callable[[Mapping[str, float], str], float]
AskLLM = Callable[[ArchiveContent, str, FeatureResult | None], LLMOutcome]


def identity(dependency: Mapping) -> tuple[str, str, str]:
    name = dependency["package"]
    if dependency["ecosystem"] == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    return dependency["ecosystem"], name, dependency["version"]


def _failed(reason: str) -> LLMOutcome:
    return LLMOutcome(status=PredictionStatus.ERROR, reason=reason)


def llm_disabled(content: ArchiveContent, ecosystem: str,
                 features: FeatureResult | None) -> LLMOutcome:
    return _failed("llm_disabled")


def make_llm(settings: Mapping, transport: Transport, *, log_path: Path | None = None,
             sleep: Callable[[float], None] = time.sleep,
             monotonic: Callable[[], float] = time.monotonic) -> AskLLM:
    """The LLM step with the prompt, selector and limits of ``llm.toml``."""
    if settings["prompt"] not in PROMPTS:
        raise ValueError(f"llm.toml: prompt is {settings['prompt']!r}, expected one of {PROMPTS}")
    if settings["file_selector"] != f"selector-v{SELECTOR_VERSION}":
        raise ValueError(f"llm.toml names {settings['file_selector']}, "
                         f"the code is selector-v{SELECTOR_VERSION}")
    limits = settings["client"]
    client = LLMClient(transport, ClientConfig(
        timeout_s=limits["timeout_s"], max_retries=limits["max_retries"],
        max_cost_usd=limits["max_cost_usd"], pricing=Pricing(**settings["pricing"])),
        log_path=log_path, sleep=sleep, monotonic=monotonic)
    selector = SelectorConfig(**settings["selector"])
    last_start, stopped = -float("inf"), None

    def ask(content: ArchiveContent, ecosystem: str, features: FeatureResult | None,
            ) -> LLMOutcome:
        nonlocal last_start, stopped
        if stopped:
            return _failed(stopped)
        selection = select_files(content, ecosystem, selector)
        if not selection.files:
            return _failed("no_content")
        findings = (features.evidence if features and settings["prompt"] == "static_evidence"
                    else ())
        prompt = build_prompt(settings["prompt"], ecosystem, selection, findings=findings)
        wait = limits["min_interval_s"] - (monotonic() - last_start)
        if wait > 0:
            sleep(wait)
        last_start = monotonic()
        result = client.complete(prompt.request(settings["model"], settings["max_output_tokens"]))
        outcome = LLMOutcome.from_result(result, interpret(result))
        if outcome.reason in STOP_REASONS:
            stopped = outcome.reason
        return outcome

    return ask


def scan_file(dependency: Mapping, file: PackageFile, score: Score, ask_llm: AskLLM,
              config: HybridConfig, run_id: str) -> dict:
    """Verdict and reasons for one package file that is already in memory."""
    ecosystem = dependency["ecosystem"]
    content = read_archive_bytes(file.data, file.filename)
    readable = not content.error and bool(content.files)
    features = extract_features(content, ecosystem) if content.files else None
    # Links, unsafe paths and code files left unread; dataset metadata is dropped on purpose.
    unread = [path for path, why in features.files_skipped
              if why != "dataset_metadata"] if features else []
    # A score is not a verdict; an unreadable archive is an ML failure, which the rule routes.
    ml = {"sample_id": f"{ecosystem}:{dependency['package']}@{dependency['version']}",
          "run_id": run_id,
          "status": str(PredictionStatus.INCONCLUSIVE if readable else PredictionStatus.ERROR),
          "score": score(features.features, ecosystem) if readable else None}
    llm = ask_llm(content, ecosystem, features) if needs_llm(ml, config) else None
    decision = decide(ml, config, llm, run_id)
    status, reason = decision["status"], decision["reason"]
    if (not readable or content.truncated or unread) and status == PredictionStatus.BENIGN:
        status, reason = str(PredictionStatus.INCONCLUSIVE), "archive_not_fully_read"
    warnings = []
    if file.source == "local" and file.verified_by is None:
        # Nothing shows that this file is the named package, so it cannot clear that package.
        unverified = ("local_archive_hash_mismatch" if file.hash_mismatch
                      else "local_archive_not_verified")
        warnings.append(unverified)
        if status == PredictionStatus.BENIGN:
            status, reason = str(PredictionStatus.INCONCLUSIVE), unverified
    if content.error or not content.files:
        warnings.append("archive_error" if content.error else "empty_archive")
    if content.truncated:
        warnings.append("archive_over_size_limits")
    if unread:
        warnings.append("files_not_read")
    if file.not_scanned:
        warnings.append("other_published_files_not_scanned")
    return {
        "status": status, "reason": reason, "stage": decision["stage"],
        "route": decision["route"], "ml_score": decision["score"],
        "ml_threshold": config.threshold, "routed_to_llm": decision["routed_to_llm"],
        "llm_status": decision["llm_status"], "llm_reason": decision["llm_reason"],
        "evidence": decision["evidence"],
        "static_evidence": features.evidence[:STATIC_EVIDENCE_LIMIT] if features else [],
        "warnings": warnings,
        "artifact": {"filename": file.filename, "sha256": file.sha256, "source": file.source,
                     "url": file.url, "verified_by": file.verified_by,
                     "not_scanned": list(file.not_scanned)},
        "latency_ms": decision["latency_ms"],  # of the LLM call; None when none was made
        "input_tokens": decision["input_tokens"], "output_tokens": decision["output_tokens"],
        "cost_usd": decision["cost_usd"],
    }


def scan(dependencies: Iterable[Mapping], score: Score, ask_llm: AskLLM, config: HybridConfig,
         run_id: str, *, local: Mapping[tuple, Path] | None = None,
         get_file: Callable[[Mapping], PackageFile] = fetch,
         progress: Callable[[str], None] = lambda message: None) -> tuple[dict, int]:
    """Return the report and the exit code: 1 malicious found, 0 all benign, 2 incomplete."""
    dependencies, local = list(dependencies), local or {}
    results: dict[tuple, dict] = {}
    rows = []
    for number, dependency in enumerate(dependencies, 1):
        if dependency["status"] == PredictionStatus.UNSUPPORTED:
            rows.append(dict(dependency))
            continue
        key = identity(dependency)
        if key not in results:
            progress(f"[{number}/{len(dependencies)}] {key[0]}:{key[1]}@{key[2]}")
            try:
                file = (read_local(local[key], dependency.get("integrity")) if key in local
                        else get_file(dependency))
            except FetchError as exc:
                results[key] = {"status": str(PredictionStatus.ERROR), "reason": exc.reason,
                                "stage": "download"}
            else:
                results[key] = scan_file(dependency, file, score, ask_llm, config, run_id)
        rows.append({**dependency, **results[key]})
    counts = Counter(row["status"] for row in rows)
    complete = bool(rows) and counts.keys() <= {PredictionStatus.BENIGN,
                                                PredictionStatus.MALICIOUS}
    scanned = list(results.values())
    report = {
        "mode": "scan", "run_id": run_id, "status": "complete" if complete else "incomplete",
        "note": METHOD_NOTE, "decision_rule": config.name,
        "summary": {
            "declared_entries": len(rows), "unique_packages": len(scanned),
            "sent_to_llm": sum(r.get("latency_ms") is not None for r in scanned),
            "cost_usd": round(sum(r.get("cost_usd") or 0.0 for r in scanned), 6),
            "by_status": {status.value: counts[status] for status in PredictionStatus},
        },
        "dependencies": rows,
    }
    return report, 1 if counts[PredictionStatus.MALICIOUS] else (0 if complete else 2)


def _clean(value: object, limit: int = 160) -> str:
    """One printable line: package text must not reach the terminal as control characters."""
    text = "".join(c if c.isprintable() else " " for c in str(value))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _why(row: Mapping) -> str:
    if row["status"] == PredictionStatus.UNSUPPORTED:
        return row["reason"]
    if row["stage"] == "download":
        return f"package file not checked: {row['reason']}"
    score = "ML score unavailable" if row["ml_score"] is None else (
        f"ML score {row['ml_score']:.3f}, threshold {row['ml_threshold']:g}")
    if row["route"] == ROUTE_BELOW:
        return f"{score}: below the threshold, not sent to the LLM"
    if row["reason"]:
        return f"{score}; no verdict: {row['reason']}"
    return f"{score}; LLM verdict: {row['llm_status']}"


def _location(item: Mapping) -> str:
    return f"{item['path']}:{item['line']}" if item.get("line") else str(item["path"])


def format_text(report: Mapping) -> str:
    """Report for people: problems first, each with its reason and the code it points to."""
    order = [PredictionStatus.MALICIOUS, PredictionStatus.ERROR, PredictionStatus.INCONCLUSIVE,
             PredictionStatus.UNSUPPORTED, PredictionStatus.BENIGN]
    lines = []
    for row in sorted(report["dependencies"], key=lambda r: order.index(r["status"])):
        name = (f"{row['package']}@{row['version']}" if "package" in row and "version" in row
                else row.get("declaration") or row.get("path") or "?")
        lines.append(f"{row['status'].upper():13}{row['ecosystem']}:{_clean(name)}")
        lines.append(f"    {_clean(_why(row), 240)}")
        for warning in row.get("warnings", []):
            lines.append(f"    ! {warning}")
        if row["status"] in (PredictionStatus.BENIGN, PredictionStatus.UNSUPPORTED):
            continue
        for item in row.get("evidence", []):
            lines.append(f"    - {_clean(_location(item))}  {_clean(item['description'], 240)}")
        if not row.get("evidence"):
            for item in row.get("static_evidence", []):
                lines.append(f"    - {_clean(_location(item))}  [{item['feature']}] "
                             f"{_clean(item['snippet'])}")
    summary = report["summary"]
    counts = ", ".join(f"{count} {status}" for status, count in summary["by_status"].items()
                       if count) or "no dependencies"
    lines.append("")
    lines.append(f"{summary['declared_entries']} entries, {summary['unique_packages']} packages: "
                 f"{counts}.")
    lines.append(f"LLM: {summary['sent_to_llm']} packages, {summary['cost_usd']:.4f} USD at list "
                 f"price. Scan {report['status']}.")
    lines.append(report["note"])
    return "\n".join(lines)
