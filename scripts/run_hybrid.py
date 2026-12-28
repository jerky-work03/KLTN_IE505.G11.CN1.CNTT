"""Chay pipeline hybrid ML -> LLM (T49) tren validation, hoac test khi them --final.

Buoc 1, cham diem bang mo hinh ML chinh (can scikit-learn; chi doc CSV dac trung):

    PYTHONPATH=src python scripts/run_hybrid.py score --features data/processed/features.csv \
      --out ~/kltn-runs/<run>/ml_scores_val.jsonl

Buoc 2, chi gui LLM cac goi dat nguong (chay tren VM, noi co archive):

    PYTHONPATH=src python scripts/run_hybrid.py run --scores ~/kltn-runs/<run>/ml_scores_val.jsonl \
      --jobs ~/kltn-runs/guarddog-batch-6000-20261207/jobs.json --strategy zero_shot \
      --out-dir ~/kltn-runs/<run>

Quy tac:
- Nguong va quy tac doc tu configs/experiments/hybrid.toml; model, gioi han va gia tu llm.toml.
- Tap test bi khoa: can --final, va kieu prompt phai trung voi ``prompt`` da chon trong llm.toml.
- Archive chi doc trong bo nho, kiem tra SHA-256 truoc; khong giai nen ra dia, khong chay ma.
  Nhan va sample_id khong vao prompt.
- Cau tra loi LLM luu o llm_results.jsonl theo SHA-256 cua prompt; chay lai cung lenh se dung lai,
  nen dung luong free tier (500 request/ngay) co the chia nhieu ngay.
- predictions.jsonl va summary.json chi ghi khi moi goi da co ket luan. Output nam ngoai Git.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from kltn.contracts import PredictionStatus
from kltn.evaluation.compare import match_key
from kltn.hybrid.pipeline import (
    HybridConfig,
    LLMOutcome,
    load_config,
    needs_llm,
    run_pipeline,
    summarize,
)
from kltn.llm.selector import SELECTOR_VERSION

STRATEGIES = ("zero_shot", "static_evidence")  # few_shot can vi du da cham tay tu train
STOP_REASONS = ("rate_limited", "budget_exceeded")
SCORE_DECIMALS = 6
MODEL_KEY = {"random_forest": "rf", "xgboost": "xgb"}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def write_jsonl(path: Path, rows: Iterable[Mapping]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")


def read_split(path: Path, part: str) -> dict[str, dict]:
    """match_key -> row of the split file, for one part only."""
    with path.open(encoding="utf-8", newline="") as source:
        return {match_key(r["sample_id"]): r for r in csv.DictReader(source) if r["split"] == part}


def score_records(sample_ids: Iterable[str], scores: Iterable[float], method: str, run_id: str,
                  split: str) -> list[dict]:
    """ML predictions for routing. A score is not a verdict, so the status is inconclusive.

    Scores are rounded like the threshold in results/screening_threshold.json: averaging trees
    in parallel changes the last bits, which would move packages sitting on the threshold.
    """
    return [{"sample_id": sid, "method": method, "run_id": run_id, "split": split,
             "status": str(PredictionStatus.INCONCLUSIVE), "label": None,
             "score": round(float(score), SCORE_DECIMALS)}
            for sid, score in zip(sample_ids, scores, strict=True)]


def take(records: list[dict], limit: int | None) -> list[dict]:
    """``limit`` packages in an order that depends only on their id (no label, no score)."""
    if limit is None:
        return records
    return sorted(records, key=lambda r: hashlib.sha256(
        match_key(r["sample_id"]).encode()).hexdigest())[:limit]


def failure_record(sample_id: str, strategy: str, prompt_sha256: str | None, reason: str) -> dict:
    """The package could not be shown to the LLM: an LLM-stage failure, never benign."""
    return {"sample_id": sample_id, "strategy": strategy, "prompt_sha256": prompt_sha256,
            "answered": False, "status": str(PredictionStatus.ERROR), "reason": reason,
            "evidence": [], "latency_ms": None, "input_tokens": None, "output_tokens": None,
            "retry_count": 0, "cost_usd": None}


def to_outcome(record: Mapping) -> LLMOutcome:
    return LLMOutcome(
        status=PredictionStatus(record["status"]), reason=record["reason"],
        evidence=tuple(record["evidence"]), latency_ms=record["latency_ms"],
        input_tokens=record["input_tokens"], output_tokens=record["output_tokens"],
        retry_count=record["retry_count"], cost_usd=record["cost_usd"])


def collect(routed: list[dict], ask: Callable[[dict], dict], store: Path,
            ) -> tuple[dict[str, dict], str | None]:
    """One LLM record per routed package. Stops at a quota or cost limit and says which."""
    outcomes: dict[str, dict] = {}
    for number, prediction in enumerate(routed, 1):
        record = ask(prediction)
        if not record.pop("cached", False):
            with store.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(json.dumps(record, ensure_ascii=False) + "\n")
        print(f"[{number}/{len(routed)}] {record['status']:12} {record['reason'] or ''}",
              flush=True)
        if record["reason"] in STOP_REASONS:
            return outcomes, record["reason"]
        outcomes[prediction["sample_id"]] = record
    return outcomes, None


def by_ecosystem(predictions: list[dict], labels: Mapping[str, str]) -> dict:
    out = {"all": summarize(predictions, labels)}
    for ecosystem in ("npm", "pypi"):
        rows = [p for p in predictions if p["sample_id"].startswith(f"{ecosystem}:")]
        out[ecosystem] = summarize(rows, labels)
    return out


def total_spend(calls_path: Path) -> dict:
    """Every LLM call of this run directory, over all resumed runs and repeated requests."""
    calls = read_jsonl(calls_path)
    return {"calls": len(calls), "failed_calls": sum(not c["ok"] for c in calls),
            "retries": sum(c["retry_count"] for c in calls),
            "input_tokens": sum(c["input_tokens"] or 0 for c in calls),
            "output_tokens": sum(c["output_tokens"] or 0 for c in calls),
            "cost_usd": round(sum(c["cost_usd"] or 0.0 for c in calls), 6)}


def format_table(scopes: Mapping[str, Mapping]) -> str:
    """Main metrics; undecided benign packages always stand next to the FPR they leave out."""
    def show(value: float | None) -> str:
        return "-" if value is None else f"{value:.4f}"

    rows = ["| Pham vi | Precision | Recall | F1 | FPR | Lanh tinh chua ket luan | Goi LLM |",
            "|---|---|---|---|---|---|---|"]
    for name, s in scopes.items():
        rows.append(f"| {name} | {show(s['precision'])} | {show(s['recall'])} | {show(s['f1'])} "
                    f"| {show(s['fpr'])} | {s['benign_undecided']}/{s['labeled']['benign']} "
                    f"| {s['routed_to_llm']}/{s['samples']} |")
    return "\n".join(rows)


def _commit() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True, cwd=ROOT).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "UNRECORDED"


def _load_dotenv(path: Path) -> None:
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        name, sep, value = line.partition("=")
        if sep and not name.strip().startswith("#") and name.strip() not in os.environ:
            os.environ[name.strip()] = value.strip().strip('"').strip("'")


def score_command(args: argparse.Namespace) -> int:
    from kltn.baselines.ml import load_dataset, make_model

    if args.part == "test" and not args.final:
        print("Tap test bi khoa: them --final khi moi lua chon da chot.", file=sys.stderr)
        return 2
    ml = tomllib.loads(args.ml_config.read_text(encoding="utf-8"))
    if ml.get("status") != "selected" or not ml.get("main_model"):
        print(f"{args.ml_config} khong phai mo hinh chinh da chon.", file=sys.stderr)
        return 2
    data = load_dataset(args.features, args.split, ml["feature_set"])
    method, model = make_model(MODEL_KEY[ml["method"]], ml["params"])
    train, part = data.splits == "train", data.splits == args.part
    model.fit(data.X[train], data.y[train])
    scores = model.predict_proba(data.X[part])[:, 1]
    run_id = f"ml-score-{args.part}-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    ids = [sid for sid, keep in zip(data.sample_ids, part, strict=True) if keep]
    records = score_records(ids, scores, method, run_id, args.part)
    out = args.out.expanduser()
    write_jsonl(out, records)
    meta = {"run_id": run_id, "project_commit": _commit(), "method": method,
            "params": ml["params"], "part": args.part, "samples": len(records),
            "ml_config_sha256": sha256_file(args.ml_config),
            "features_sha256": sha256_file(args.features),
            "split_sha256": sha256_file(args.split)}
    out.with_suffix(".meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"Da ghi {len(records)} diem vao {out}")
    return 0


def make_asker(llm: dict, jobs: Mapping[str, dict], store: Path, log_path: Path,
               examples: Sequence = (), min_interval_s: float = 0.0,
               ) -> Callable[[dict, str], dict]:
    """``ask(prediction, strategy)`` with one client, rate limit and cost cap for all strategies."""
    from kltn.data.archive import read_archive
    from kltn.features.extractor import extract_features
    from kltn.llm.client import ClientConfig, LLMClient, Pricing
    from kltn.llm.gemini import GeminiTransport
    from kltn.llm.prompts import build_prompt
    from kltn.llm.runner import interpret
    from kltn.llm.selector import SelectorConfig, select_files

    limits = llm["client"]
    client = LLMClient(
        GeminiTransport.from_env(llm["api_key_env"]),
        ClientConfig(timeout_s=limits["timeout_s"], max_retries=limits["max_retries"],
                     max_cost_usd=limits["max_cost_usd"], pricing=Pricing(**llm["pricing"])),
        log_path=log_path)
    client.usage.cost_usd = total_spend(log_path)["cost_usd"]  # the cap covers the whole run
    selector = SelectorConfig(**llm["selector"])
    answered = {(r["model"], r["prompt_id"], r["prompt_sha256"]): r
                for r in read_jsonl(store) if r["answered"]}
    last_start = -float("inf")
    interval = max(limits["min_interval_s"], min_interval_s)

    def ask(prediction: dict, strategy: str) -> dict:
        nonlocal last_start
        sample_id = prediction["sample_id"]
        job = jobs.get(match_key(sample_id))
        if job is None:
            return failure_record(sample_id, strategy, None, "archive_not_listed")
        path = Path(job["archive_path"])
        try:
            digest = sha256_file(path)
        except OSError:
            return failure_record(sample_id, strategy, None, "archive_unreadable")
        if digest != job["sha256"].lower():
            return failure_record(sample_id, strategy, None, "archive_hash_mismatch")
        content = read_archive(path)
        selection = select_files(content, job["ecosystem"], selector)
        if not selection.files:
            return failure_record(sample_id, strategy, None, "no_content")
        findings = (extract_features(content, job["ecosystem"]).evidence
                    if strategy == "static_evidence" else ())
        prompt = build_prompt(strategy, job["ecosystem"], selection, findings=findings,
                              examples=examples if strategy == "few_shot" else ())
        request = prompt.request(llm["model"], llm["max_output_tokens"])
        digest = hashlib.sha256(json.dumps([request.system, request.user],
                                           ensure_ascii=False).encode()).hexdigest()
        previous = answered.get((llm["model"], prompt.prompt_id, digest))
        if previous is not None:
            source = previous.get("reused_from") or previous["sample_id"]
            return {**previous, "sample_id": sample_id, "cached": True, "reused_from": source}
        wait = interval - (time.monotonic() - last_start)
        if wait > 0:
            time.sleep(wait)
        last_start = time.monotonic()
        result = client.complete(request)
        outcome = LLMOutcome.from_result(result, interpret(result))
        record = {
            "time": datetime.now(UTC).isoformat(timespec="seconds"), "sample_id": sample_id,
            "strategy": strategy, "prompt_id": prompt.prompt_id,
            "model": llm["model"], "prompt_sha256": result.prompt_sha256,
            "selection_digest": selection.digest, "coverage": round(selection.coverage, 4),
            "answered": result.ok, "status": str(outcome.status), "reason": outcome.reason,
            "evidence": list(outcome.evidence), "latency_ms": outcome.latency_ms,
            "input_tokens": outcome.input_tokens, "output_tokens": outcome.output_tokens,
            "retry_count": outcome.retry_count, "cost_usd": outcome.cost_usd,
        }
        if result.ok:
            answered[(llm["model"], prompt.prompt_id, digest)] = record
        return record

    return ask


def run_command(args: argparse.Namespace) -> int:
    config: HybridConfig = load_config(args.hybrid_config)
    llm = tomllib.loads(args.llm_config.read_text(encoding="utf-8"))
    if llm["file_selector"] != f"selector-v{SELECTOR_VERSION}":
        print(f"llm.toml ghi {llm['file_selector']} nhung code la selector-v{SELECTOR_VERSION}.",
              file=sys.stderr)
        return 2
    scores = read_jsonl(args.scores.expanduser())
    parts = {r["split"] for r in scores}
    if len(parts) != 1:
        print(f"File diem phai thuoc dung mot tap, dang co {sorted(parts)}.", file=sys.stderr)
        return 2
    part = parts.pop()
    if part == "test" and not (args.final and llm["prompt"] == args.strategy):
        print("Tap test bi khoa: can --final va --strategy trung voi prompt da chon trong "
              "llm.toml.", file=sys.stderr)
        return 2
    truth = read_split(args.split, part)
    labels = {r["sample_id"]: truth[match_key(r["sample_id"])]["label"] for r in scores}
    if len(scores) != len(truth):
        print(f"File diem co {len(scores)} goi, split co {len(truth)}.", file=sys.stderr)
        return 2

    chosen = take(scores, args.limit)
    routed = [p for p in chosen if needs_llm(p, config)]
    n_mal = sum(labels[p["sample_id"]] == "malicious" for p in chosen)
    mal_routed = sum(labels[p["sample_id"]] == "malicious" for p in routed)
    print(f"{part}: {len(chosen)} goi, gui LLM {len(routed)}; goi doc duoc gui {mal_routed}/{n_mal}")
    if args.dry_run:
        return 0

    out = args.out_dir.expanduser()
    out.mkdir(parents=True, exist_ok=True)
    run_config = {
        "run_id": out.name, "mode": "partial" if args.limit else "full", "part": part,
        "limit": args.limit, "strategy": args.strategy, "decision_rule": config.name,
        "model": llm["model"], "file_selector": llm["file_selector"],
        "scores_sha256": sha256_file(args.scores.expanduser()),
        "split_sha256": sha256_file(args.split),
        "hybrid_config_sha256": sha256_file(args.hybrid_config),
        "llm_config_sha256": sha256_file(args.llm_config),
        "jobs_sha256": sha256_file(args.jobs.expanduser()),
    }
    config_path = out / "run_config.json"
    if config_path.exists():
        saved = json.loads(config_path.read_text(encoding="utf-8"))
        if {k: saved.get(k) for k in run_config} != run_config:
            print("Thu muc output thuoc cau hinh khac; dung --out-dir moi.", file=sys.stderr)
            return 2
    else:
        config_path.write_text(json.dumps(
            {**run_config, "project_commit": args.commit or _commit(), "operator": args.operator},
            indent=2) + "\n", encoding="utf-8")

    _load_dotenv(ROOT / ".env")
    jobs = {match_key(j["sample_id"]): j
            for j in json.loads(args.jobs.expanduser().read_text(encoding="utf-8"))}
    try:
        asker = make_asker(llm, jobs, out / "llm_results.jsonl", out / "calls.jsonl")
    except ValueError as exc:
        print(f"Thieu cau hinh: {exc}", file=sys.stderr)
        return 2
    outcomes, stopped = collect(routed, lambda p: asker(p, args.strategy), out / "llm_results.jsonl")
    if stopped:
        print(f"Dung vi {stopped}: {len(outcomes)}/{len(routed)} goi da co ket qua. "
              "Chay lai cung lenh de tiep tuc.")
        return 3
    predictions = run_pipeline(chosen, config, lambda p: to_outcome(outcomes[p["sample_id"]]),
                               out.name)
    write_jsonl(out / "predictions.jsonl", predictions)
    summary = {"run_id": out.name, "mode": run_config["mode"], "part": part,
               "strategy": args.strategy, "decision_rule": config.name,
               "scopes": by_ecosystem(predictions, labels),
               "total_spend": total_spend(out / "calls.jsonl")}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(format_table(summary["scopes"]))
    print("Tong chi phi moi lan chay:", json.dumps(summary["total_spend"]))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    split = ROOT / "data/manifests/split_v1.csv"
    experiments = ROOT / "configs/experiments"

    score = commands.add_parser("score", help="cham diem bang mo hinh ML chinh")
    score.add_argument("--features", type=Path, required=True)
    score.add_argument("--split", type=Path, default=split)
    score.add_argument("--ml-config", type=Path, default=experiments / "random_forest.toml")
    score.add_argument("--part", choices=("val", "test"), default="val")
    score.add_argument("--final", action="store_true")
    score.add_argument("--out", type=Path, required=True)
    score.set_defaults(handler=score_command)

    run = commands.add_parser("run", help="dinh tuyen, goi LLM va ket luan")
    run.add_argument("--scores", type=Path, required=True)
    run.add_argument("--jobs", type=Path, required=True)
    run.add_argument("--split", type=Path, default=split)
    run.add_argument("--hybrid-config", type=Path, default=experiments / "hybrid.toml")
    run.add_argument("--llm-config", type=Path, default=experiments / "llm.toml")
    run.add_argument("--strategy", choices=STRATEGIES, required=True)
    run.add_argument("--out-dir", type=Path, required=True)
    run.add_argument("--limit", type=int, help="chi chay N goi, chon theo hash cua sample_id")
    run.add_argument("--operator", default="UNRECORDED")
    run.add_argument("--commit", help="commit cua code khi chay ngoai Git")
    run.add_argument("--dry-run", action="store_true", help="chi dem dinh tuyen, khong goi API")
    run.add_argument("--final", action="store_true")
    run.set_defaults(handler=run_command)
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
