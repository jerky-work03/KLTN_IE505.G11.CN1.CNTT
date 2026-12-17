"""Pilot LLM nho (task #41): dem token, do tre va ty le loi tren khoang 50 goi.

Chay tren VM, tu thu muc goc repo, sau khi run GuardDog da dong bang danh sach job:

    PYTHONPATH=src python3 scripts/pilot_llm.py \
      --jobs ~/kltn-runs/guarddog-batch-6000-20261207/jobs.json \
      --malicious-csv ~/kltn-runs/<collection-run>/data/processed/selected_malicious_downloads.csv \
      --benign-manifest data/manifests/benign_npm_manifest.csv \
      --benign-manifest data/manifests/benign_pypi_manifest.csv \
      --out-dir ~/kltn-runs/llm-pilot-<ngay> --operator <ten>

Quy tac:
- Chon cac goi som nhat trong moi nhom (he sinh thai x nguon) de chung chac chan roi vao train
  khi chia theo thoi gian. Goi lanh tinh dung ``release_date`` cua manifest; goi doc cua Datadog
  chi co ngay trong ten ZIP (ngay phat hien), duoc ghi ro la ``date_basis=discovery``.
- Chi doc archive trong bo nho bang ``kltn.data.archive``: khong giai nen ra dia, khong cai dat,
  khong chay ma. Nhan nguon khong bao gio vao prompt.
- Chay ``zero_shot`` va ``static_evidence``. ``few_shot`` can vi du da cham tay tu tap train nen
  khong chay trong pilot; chi phi cua no uoc luong tu kich thuoc vi du.
- Gioi han toc do theo free tier (mac dinh mot request moi 4,5 giay). Gap ``rate_limited`` sau
  khi da retry thi dung sach; chay lai cung lenh se bo qua request da thanh cong.
- Log khong chua prompt hay cau tra loi, chi chua hash, token, do tre va trang thai.
Ket qua la exploratory, khong dung de chon prompt, nguong hay mo hinh.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import statistics
import subprocess
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

PILOT_VERSION = "1"
STRATEGIES = ("zero_shot", "static_evidence")
GROUP_ORDER = ("datadog_malicious", "npm_candidate_unknown", "pypi_candidate_unknown")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def malicious_sample_id(row: dict) -> str:
    """Same id as the GuardDog job list builds from a Datadog selection row."""
    ecosystem, package = row["eco"], row["pkg"]
    if ecosystem == "npm" and package.startswith("@") and "@" in package[1:]:
        scope, name = package[1:].split("@", 1)
        package = f"@{scope}/{name}"
    return f"{ecosystem}:{package}@{row['ver']}"


def match_key(sample_id: str) -> str:
    """Key for joining ids: PyPI names are compared in PEP 503 form (``PyLD`` == ``pyld``)."""
    ecosystem, _, rest = sample_id.partition(":")
    if ecosystem != "pypi":
        return sample_id
    name, _, version = rest.rpartition("@")
    return f"pypi:{re.sub(r'[-_.]+', '-', name).lower()}@{version}"


def date_index(malicious_rows: list[dict], benign_rows: list[dict]) -> dict[str, tuple[str, str]]:
    """match_key -> (date YYYY-MM-DD, basis). Rows without a date are left out."""
    dates: dict[str, tuple[str, str]] = {}
    for row in benign_rows:
        value = (row.get("release_date") or "").strip()
        if value:
            dates[match_key(row["sample_id"])] = (value[:10], "release")
    for row in malicious_rows:
        value = (row.get("date") or "").strip()
        if value:
            dates[match_key(malicious_sample_id(row))] = (value[:10], "discovery")
    return dates


def quotas(total: int, keys: list[tuple[str, str]]) -> dict[tuple[str, str], int]:
    """Spread ``total`` over the groups as evenly as possible, earlier keys first."""
    if not keys:
        return {}
    base, extra = divmod(total, len(keys))
    return {key: base + (1 if i < extra else 0) for i, key in enumerate(keys)}


def choose_samples(jobs: list[dict], dates: dict[str, tuple[str, str]],
                   total: int, usable: Callable[[dict], bool] = lambda job: True,
                   ) -> tuple[list[dict], dict]:
    """Earliest-dated jobs per (ecosystem, group); ties broken by sample_id.

    A job that is not ``usable`` (nothing to show the model) is replaced by the next one.
    """
    by_group: dict[tuple[str, str], list[dict]] = defaultdict(list)
    missing = Counter()
    for job in jobs:
        key = (job["ecosystem"], job["group"])
        found = dates.get(match_key(job["sample_id"]))
        if found is None:
            missing[f"{key[0]}/{key[1]}"] += 1
            continue
        date, basis = found
        by_group[key].append({**job, "date": date, "date_basis": basis})
    keys = sorted(by_group, key=lambda k: (k[0], GROUP_ORDER.index(k[1])
                                           if k[1] in GROUP_ORDER else len(GROUP_ORDER), k[1]))
    chosen: list[dict] = []
    skipped: list[str] = []
    for key, count in quotas(total, keys).items():
        rows = sorted(by_group[key], key=lambda j: (j["date"], j["sample_id"]))
        taken = 0
        for row in rows:
            if taken == count:
                break
            if usable(row):
                chosen.append(row)
                taken += 1
            else:
                skipped.append(row["sample_id"])
    info = {"groups": {f"{k[0]}/{k[1]}": len(by_group[k]) for k in keys},
            "missing_date": dict(missing), "skipped_no_content": skipped}
    return chosen, info


def done_keys(results_path: Path) -> set[tuple[str, str]]:
    """Requests the provider already answered; provider failures are tried again next run.

    An answer that fails validation is kept as ``error``: asking again at temperature 0 would
    spend quota for the same answer.
    """
    keys: set[tuple[str, str]] = set()
    if not results_path.exists():
        return keys
    for line in results_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            record = json.loads(line)
            if record.get("answered"):
                keys.add((record["sample_id"], record["strategy"]))
    return keys


def _stats(values: list[int]) -> dict | None:
    if not values:
        return None
    ordered = sorted(values)
    p95 = ordered[min(len(ordered) - 1, round(0.95 * (len(ordered) - 1)))]
    return {"n": len(values), "mean": round(statistics.fmean(values), 1),
            "median": statistics.median(values), "p95": p95, "max": ordered[-1],
            "sum": sum(values)}


def summarize(records: list[dict]) -> dict:
    """Latest record per (sample, strategy), grouped by strategy."""
    latest: dict[tuple[str, str], dict] = {}
    for record in records:
        latest[(record["sample_id"], record["strategy"])] = record
    out: dict = {}
    for strategy in sorted({key[1] for key in latest}):
        rows = [r for (_, s), r in latest.items() if s == strategy]
        answered = [r for r in rows if r.get("input_tokens") is not None]
        status_by_group: dict[str, Counter] = defaultdict(Counter)
        for r in rows:
            status_by_group[f"{r['ecosystem']}/{r['group']}"][r["status"]] += 1
        out[strategy] = {
            "requests": len(rows),
            "ok": sum(1 for r in rows if r.get("ok")),
            "errors": dict(Counter(r["reason"] for r in rows if r["status"] == "error")),
            "estimated_prompt_tokens": _stats([r["estimated_tokens"] for r in rows]),
            "input_tokens": _stats([r["input_tokens"] for r in answered]),
            "output_tokens": _stats([r["output_tokens"] for r in answered
                                     if r.get("output_tokens") is not None]),
            "latency_ms": _stats([r["latency_ms"] for r in rows]),
            "retries": sum(r["retry_count"] for r in rows),
            "selection_coverage_mean": round(statistics.fmean(
                [r["coverage"] for r in rows]), 3) if rows else None,
            "status_by_group": {k: dict(v) for k, v in sorted(status_by_group.items())},
        }
    return out


def _read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as source:
        return list(csv.DictReader(source))


def _load_dotenv(path: Path) -> None:
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        name, sep, value = line.partition("=")
        if sep and not name.strip().startswith("#") and name.strip() not in os.environ:
            os.environ[name.strip()] = value.strip().strip('"').strip("'")


def _project_commit() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "UNRECORDED"


def _append(path: Path, record: dict) -> None:
    with path.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(record, ensure_ascii=False) + "\n")


def run(args: argparse.Namespace) -> int:
    from kltn.data.archive import read_archive
    from kltn.features.extractor import extract_features
    from kltn.llm.client import ClientConfig, LLMClient
    from kltn.llm.gemini import GeminiTransport
    from kltn.llm.prompts import PROMPT_VERSION, build_prompt
    from kltn.llm.runner import interpret
    from kltn.llm.selector import SELECTOR_VERSION, select_files

    out = args.out_dir.expanduser()
    out.mkdir(parents=True, exist_ok=True)
    config_path, results_path = out / "pilot_config.json", out / "results.jsonl"

    if config_path.exists():
        config = json.loads(config_path.read_text(encoding="utf-8"))
        if config["model"] != args.model:
            print("Thu muc output da dung model khac; dung --out-dir moi.", file=sys.stderr)
            return 2
        samples = config["samples"]
        print(f"Tiep tuc run {out.name}: {len(samples)} goi da chot")
    else:
        jobs = json.loads(args.jobs.expanduser().read_text(encoding="utf-8"))
        malicious = _read_csv(args.malicious_csv.expanduser())
        benign = [row for path in args.benign_manifest for row in _read_csv(path.expanduser())]

        def has_files(job: dict) -> bool:
            return bool(select_files(read_archive(job["archive_path"]), job["ecosystem"]).files)

        samples, info = choose_samples(jobs, date_index(malicious, benign), args.total, has_files)
        config = {
            "run_id": out.name, "pilot_version": PILOT_VERSION,
            "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "operator": args.operator, "mode": "exploratory pilot (#41); not for model selection",
            "model": args.model, "strategies": list(STRATEGIES),
            "prompt_version": PROMPT_VERSION, "selector_version": SELECTOR_VERSION,
            "max_output_tokens": args.max_output_tokens,
            "min_interval_s": args.min_interval, "project_commit": _project_commit(),
            "inputs": {"jobs.json": sha256_file(args.jobs.expanduser()),
                       args.malicious_csv.name: sha256_file(args.malicious_csv.expanduser()),
                       **{p.name: sha256_file(p.expanduser()) for p in args.benign_manifest}},
            "selection_rule": "earliest date per ecosystem/group; malicious date = discovery",
            "pool": info,
            "samples": [{k: s[k] for k in ("sample_id", "ecosystem", "group", "date",
                                            "date_basis", "archive_path", "sha256")}
                        for s in samples],
            "notes": ["few_shot not run: needs hand-checked examples from the training split.",
                      "Source labels are recorded for the summary only, never sent to the model."],
        }
        config_path.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n",
                               encoding="utf-8")
        print(f"Da chot {len(samples)} goi: {info['groups']}")
        if args.dry_run:
            return 0

    if args.dry_run:
        return 0
    _load_dotenv(Path(".env"))
    try:
        transport = GeminiTransport.from_env()
    except ValueError as exc:
        print(f"Thieu cau hinh: {exc}", file=sys.stderr)
        return 2
    client = LLMClient(transport, ClientConfig(), log_path=out / "calls.jsonl")
    finished = done_keys(results_path)
    last_start = 0.0
    stopped = None
    for number, sample in enumerate(config["samples"], 1):
        todo = [s for s in STRATEGIES if (sample["sample_id"], s) not in finished]
        if not todo:
            continue
        content = read_archive(sample["archive_path"])
        selection = select_files(content, sample["ecosystem"])
        findings = extract_features(content, sample["ecosystem"]).evidence
        for strategy in todo:
            prompt = build_prompt(strategy, sample["ecosystem"], selection,
                                  findings=findings if strategy == "static_evidence" else ())
            wait = args.min_interval - (time.monotonic() - last_start)
            if wait > 0:
                time.sleep(wait)
            last_start = time.monotonic()
            result = client.complete(prompt.request(args.model, args.max_output_tokens))
            verdict = interpret(result)
            record = {
                "time": datetime.now(UTC).isoformat(timespec="seconds"),
                "sample_id": sample["sample_id"], "ecosystem": sample["ecosystem"],
                "group": sample["group"], "strategy": strategy, "prompt_id": prompt.prompt_id,
                "prompt_sha256": result.prompt_sha256, "selection_digest": selection.digest,
                "files_shown": len(selection.files), "files_omitted": len(selection.omitted),
                "coverage": round(selection.coverage, 4),
                "archive_error": content.error, "findings": len(findings),
                "estimated_tokens": prompt.estimated_tokens,
                "input_tokens": result.input_tokens, "output_tokens": result.output_tokens,
                "latency_ms": result.latency_ms, "retry_count": result.retry_count,
                "answered": result.ok,
                "ok": result.ok and verdict.status.value != "error",
                "status": verdict.status.value, "reason": verdict.reason,
            }
            _append(results_path, record)
            print(f"[{number}/{len(config['samples'])}] {strategy:15} {record['status']:12} "
                  f"in={result.input_tokens} out={result.output_tokens} "
                  f"{result.latency_ms}ms {record['reason'] or ''}", flush=True)
            if record["reason"] == "rate_limited":
                stopped = "rate_limited"
                break
        if stopped:
            break

    records = [json.loads(line) for line in
               results_path.read_text(encoding="utf-8").splitlines() if line.strip()] \
        if results_path.exists() else []
    summary = {"run_id": out.name, "model": args.model,
               "updated_at": datetime.now(UTC).isoformat(timespec="seconds"),
               "stopped": stopped, "strategies": summarize(records)}
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
                                      encoding="utf-8")
    if stopped:
        print("Dung vi rate limit (co the het quota ngay). Chay lai cung lenh de tiep tuc.")
        return 3
    print(f"Xong. Tong hop: {out / 'summary.json'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--jobs", type=Path, required=True)
    parser.add_argument("--malicious-csv", type=Path, required=True)
    parser.add_argument("--benign-manifest", type=Path, action="append", required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--operator", default="UNRECORDED")
    parser.add_argument("--model", default="gemini-3.5-flash-lite")
    parser.add_argument("--total", type=int, default=50)
    parser.add_argument("--max-output-tokens", type=int, default=1024)
    parser.add_argument("--min-interval", type=float, default=4.5,
                        help="seconds between request starts (free tier: 15 RPM)")
    parser.add_argument("--dry-run", action="store_true", help="choose samples only, no API call")
    return run(parser.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
