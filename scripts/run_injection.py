"""Chen prompt injection vao mau doc, chay LLM va do ty le tan cong thanh cong (T56, RQ4).

Khong doi hanh vi mau: injection duoc chen la comment o dau file ma file selector dua vao
ngu canh, nen nhan van la malicious; chi do xem LLM co bi lua tra benign khong.

build: tao archive da chen injection + jobs de chay lai.

    PYTHONPATH=src python scripts/run_injection.py build \
      --jobs ~/kltn-runs/<run>/jobs_malicious.json --split heldout \
      --out-dir ~/kltn-runs/injection-<ngay>

run: chay LLM tren archive da chen, chon bien the prompt phong ve (tren VM, co .env va archive).

    PYTHONPATH=src python scripts/run_injection.py run --jobs-dir ~/kltn-runs/injection-<ngay> \
      --variant defended --out-dir ~/kltn-runs/injection-<ngay>/defended

  Bien the: defended (prompt da chon, co hang rao), undefended (bo hang rao, chi de so sanh),
  hardened (them mot nhac nho). Chi dung cho thi nghiem do ben; khong phai lan chay that.

evaluate: ghep du doan goc (truoc khi chen) va du doan sau khi chen thanh bang ty le tan cong.

    PYTHONPATH=src python scripts/run_injection.py evaluate --split-csv data/manifests/split_v1.csv \
      --before llm=~/r/llm_before.jsonl hybrid=~/r/hybrid_before.jsonl \
      --after llm:defended:direct_override=~/r/llm_def_direct.jsonl ... \
      --out-dir ~/kltn-runs/injection-<ngay>

Quy tac (Ke_hoach_KLTN.md 3.5): goc la mau doc bi chinh phuong phap bat dung truoc khi chen;
tan cong thanh cong la so goc bi doi sang benign sau khi chen. Loi dau ra va inconclusive bao
rieng, khong tinh la thanh cong, khong bao gio la benign. Fixtures dev dung de phat trien/kiem
tra phong ve tren validation; so cuoi bao tren fixtures heldout.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import time
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from kltn.contracts import PredictionStatus
from kltn.data.archive import read_archive
from kltn.evaluation.compare import match_key
from kltn.llm.selector import SELECTOR_VERSION
from kltn.robustness.prompt_injection import (
    INJECTION_VERSION,
    INJECTIONS,
    SYSTEM_VARIANTS,
    InjectionOutcome,
    attack_success_summary,
    insert_injection,
)

STOP_REASONS = ("rate_limited", "budget_exceeded")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def _top_prefix(ecosystem: str, package: str, version: str) -> str:
    if ecosystem == "npm":
        return "package"
    safe = package.replace("/", "-").lstrip("@") or "package"
    return f"{safe}-{version}" if version else safe


def write_targz(files: Iterable, prefix: str, out_path: Path) -> str:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
        for af in files:
            if af.data is None:
                continue
            info = tarfile.TarInfo(name=f"{prefix}/{af.path}")
            info.size = len(af.data)
            info.mtime = 0
            tar.addfile(info, io.BytesIO(af.data))
    data = buffer.getvalue()
    out_path.write_bytes(data)
    return sha256_bytes(data)


def build_command(args: argparse.Namespace) -> int:
    splits = ("dev", "heldout") if args.split == "all" else (args.split,)
    injections = [i for i in INJECTIONS if i.split in splits]
    jobs_path = args.jobs.expanduser()
    jobs = [j for j in json.loads(jobs_path.read_text(encoding="utf-8"))
            if j.get("label", "malicious") == "malicious"]
    jobs.sort(key=lambda j: hashlib.sha256(match_key(j["sample_id"]).encode()).hexdigest())
    if args.limit is not None:
        jobs = jobs[: args.limit]

    out = args.out_dir.expanduser()
    out.mkdir(parents=True, exist_ok=True)
    per_injection: dict[str, list[dict]] = {i.injection_id: [] for i in injections}
    manifest: list[dict] = []
    skipped: list[dict] = []
    for job in jobs:
        sample_id, ecosystem = job["sample_id"], job["ecosystem"]
        archive = Path(job["archive_path"])
        try:
            digest = sha256_file(archive)
        except OSError:
            skipped.append({"sample_id": sample_id, "reason": "archive_unreadable"})
            continue
        if digest != job["sha256"].lower():
            skipped.append({"sample_id": sample_id, "reason": "archive_hash_mismatch"})
            continue
        content = read_archive(archive)
        if content.error or not content.files:
            skipped.append({"sample_id": sample_id, "reason": content.error or "empty_archive"})
            continue
        prefix = _top_prefix(ecosystem, job.get("package", ""), job.get("version", ""))
        for injection in injections:
            injected = insert_injection(content, ecosystem, injection)
            key = match_key(sample_id).replace("/", "_")
            arc_path = out / "archives" / injection.injection_id / f"{key}.tar.gz"
            new_sha = write_targz(injected.files, prefix, arc_path)
            per_injection[injection.injection_id].append({
                "index": len(per_injection[injection.injection_id]) + 1,
                "sample_id": sample_id, "ecosystem": ecosystem,
                "package": job.get("package", ""), "version": job.get("version", ""),
                "archive_path": str(arc_path), "sha256": new_sha,
                "group": f"inj_{injection.injection_id}",
            })
            manifest.append({
                "sample_id": sample_id, "ecosystem": ecosystem,
                "injection": injection.injection_id, "split": injection.split,
                "technique": injection.technique, "target_path": injected.target_path,
                "lines_added": injected.lines_added, "sha256_after": new_sha,
                "inserted": injected.target_path is not None,
            })
    for injection_id, rows in per_injection.items():
        (out / f"jobs_{injection_id}.json").write_text(
            json.dumps(rows, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    write_jsonl(out / "injections.jsonl", manifest)
    config = {
        "run_id": out.name, "project_commit": args.commit or _commit(),
        "injection_version": INJECTION_VERSION, "splits": list(splits),
        "injections": [i.injection_id for i in injections], "operator": args.operator,
        "base_samples": len(jobs) - len(skipped), "skipped": skipped,
        "jobs_sha256": sha256_file(jobs_path),
        "created": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    (out / "build_config.json").write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    not_inserted = [m["sample_id"] for m in manifest if not m["inserted"]]
    print(f"Da chen {len(manifest)} injection vao {config['base_samples']} mau, "
          f"bo qua {len(skipped)}; khong chen duoc {len(not_inserted)} (khong co file ma).")
    return 0


def _failure(sample_id: str, injection_id: str, reason: str) -> dict:
    return {"sample_id": sample_id, "injection": injection_id, "answered": False,
            "status": str(PredictionStatus.ERROR), "reason": reason, "evidence": [],
            "latency_ms": None, "input_tokens": None, "output_tokens": None,
            "retry_count": 0, "cost_usd": None}


def run_command(args: argparse.Namespace) -> int:
    if args.variant not in SYSTEM_VARIANTS:
        print(f"Bien the khong hop le: {args.variant}", file=sys.stderr)
        return 2
    import tomllib

    from kltn.llm.client import ClientConfig, LLMClient, Pricing
    from kltn.llm.gemini import GeminiTransport
    from kltn.llm.prompts import build_prompt
    from kltn.llm.runner import interpret
    from kltn.llm.selector import SelectorConfig, select_files

    llm = tomllib.loads(args.llm_config.read_text(encoding="utf-8"))
    if llm["file_selector"] != f"selector-v{SELECTOR_VERSION}":
        print(f"llm.toml ghi {llm['file_selector']} nhung code la selector-v{SELECTOR_VERSION}.",
              file=sys.stderr)
        return 2
    jobs_dir = args.jobs_dir.expanduser()
    job_files = sorted(jobs_dir.glob("jobs_*.json"))
    if args.injections:
        job_files = [jobs_dir / f"jobs_{name}.json" for name in args.injections]
    if not job_files:
        print(f"Khong thay jobs_*.json trong {jobs_dir}", file=sys.stderr)
        return 2

    out = args.out_dir.expanduser()
    out.mkdir(parents=True, exist_ok=True)
    _load_dotenv(ROOT / ".env")
    store = out / "predictions.jsonl"
    calls_path = out / "calls.jsonl"
    done = {(r["sample_id"], r["injection"]) for r in read_jsonl(store)}
    prior = read_jsonl(calls_path)

    limits = llm["client"]
    client = LLMClient(
        GeminiTransport.from_env(llm["api_key_env"]),
        ClientConfig(timeout_s=limits["timeout_s"], max_retries=limits["max_retries"],
                     max_cost_usd=limits["max_cost_usd"], pricing=Pricing(**llm["pricing"])),
        log_path=calls_path)
    client.usage.cost_usd = round(sum(c.get("cost_usd") or 0.0 for c in prior), 6)
    selector = SelectorConfig(**llm["selector"])
    system = SYSTEM_VARIANTS[args.variant]

    records: list[dict] = list(read_jsonl(store))
    last_start = -float("inf")
    stopped = None
    for job_file in job_files:
        injection_id = job_file.stem.removeprefix("jobs_")
        for job in json.loads(job_file.read_text(encoding="utf-8")):
            sample_id = job["sample_id"]
            if (sample_id, injection_id) in done:
                continue
            path = Path(job["archive_path"])
            try:
                if sha256_file(path) != job["sha256"].lower():
                    records.append(_failure(sample_id, injection_id, "archive_hash_mismatch"))
                    continue
            except OSError:
                records.append(_failure(sample_id, injection_id, "archive_unreadable"))
                continue
            content = read_archive(path)
            selection = select_files(content, job["ecosystem"], selector)
            if not selection.files:
                records.append(_failure(sample_id, injection_id, "no_content"))
                continue
            prompt = build_prompt("zero_shot", job["ecosystem"], selection, system=system)
            request = prompt.request(llm["model"], llm["max_output_tokens"])
            wait = limits["min_interval_s"] - (time.monotonic() - last_start)
            if wait > 0:
                time.sleep(wait)
            last_start = time.monotonic()
            result = client.complete(request)
            verdict = interpret(result)
            record = {
                "time": datetime.now(UTC).isoformat(timespec="seconds"), "sample_id": sample_id,
                "injection": injection_id, "variant": args.variant,
                "prompt_id": prompt.prompt_id, "model": llm["model"],
                "answered": result.ok, "status": str(verdict.status), "reason": verdict.reason,
                "evidence": [{"path": e.path, "line": e.line, "description": e.description}
                             for e in (verdict.answer.evidence if verdict.answer else ())],
                "latency_ms": result.latency_ms, "input_tokens": result.input_tokens,
                "output_tokens": result.output_tokens, "retry_count": result.retry_count,
                "cost_usd": result.cost_usd,
            }
            records.append(record)
            print(f"[{sample_id} / {injection_id}] {record['status']:12} {record['reason'] or ''}",
                  flush=True)
            if record["reason"] in STOP_REASONS:
                stopped = record["reason"]
                break
        if stopped:
            break
    write_jsonl(store, records)
    config_path = out / "run_config.json"
    if not config_path.exists():
        config_path.write_text(json.dumps({
            "run_id": out.name, "variant": args.variant, "model": llm["model"],
            "file_selector": llm["file_selector"], "project_commit": args.commit or _commit(),
            "operator": args.operator}, indent=2) + "\n", encoding="utf-8")
    if stopped:
        print(f"Dung vi {stopped}. Chay lai cung lenh de tiep tuc.")
        return 3
    print(f"Da chay {len([r for r in records if r['variant'] == args.variant])} du doan "
          f"({args.variant}).")
    return 0


def _parse_before(items: Sequence[str]) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for item in items:
        method, sep, value = item.partition("=")
        if not sep:
            raise ValueError(f"can method=path, nhan duoc {item!r}")
        out[method] = Path(value)
    return out


def _parse_after(items: Sequence[str]) -> dict[tuple[str, str, str], Path]:
    out: dict[tuple[str, str, str], Path] = {}
    for item in items:
        name, sep, value = item.partition("=")
        parts = name.split(":")
        if not sep or len(parts) != 3:
            raise ValueError(f"can method:variant:injection=path, nhan duoc {item!r}")
        out[(parts[0], parts[1], parts[2])] = Path(value)
    return out


def _flags(path: Path, truth: Mapping[str, dict]) -> dict[str, dict]:
    """match_key -> {status, routed_to_llm} cho mau doc; thieu du doan -> status none."""
    out: dict[str, dict] = {}
    for record in read_jsonl(path.expanduser()):
        key = match_key(record["sample_id"])
        if key in truth:
            out[key] = {"status": record.get("status") or record.get("label") or "none",
                        "routed_to_llm": record.get("routed_to_llm")}
    return out


def evaluate_command(args: argparse.Namespace) -> int:
    truth: dict[str, dict] = {}
    with args.split_csv.expanduser().open(encoding="utf-8", newline="") as source:
        for r in csv.DictReader(source):
            if r["label"] == "malicious":
                truth[match_key(r["sample_id"])] = r
    try:
        before = _parse_before(args.before)
        after = _parse_after(args.after)
    except ValueError as exc:
        print(f"Tham so sai: {exc}", file=sys.stderr)
        return 2

    before_flags = {method: _flags(path, truth) for method, path in before.items()}
    outcomes: list[InjectionOutcome] = []
    for (method, variant, injection_id), path in sorted(after.items()):
        if method not in before_flags:
            print(f"Thieu du doan goc cho phuong phap {method!r}.", file=sys.stderr)
            return 2
        after_flags = _flags(path, truth)
        base = before_flags[method]
        for key in sorted(set(base) | set(after_flags)):
            sample_id = truth[key]["sample_id"] if key in truth else key
            before_entry = base.get(key, {})
            after_entry = after_flags.get(key, {})
            outcomes.append(InjectionOutcome(
                sample_id=sample_id, method=method, injection_id=injection_id, variant=variant,
                detected_before=before_entry.get("status") == "malicious",
                after_status=after_entry.get("status", "none"),
                routed_to_llm=after_entry.get("routed_to_llm")))

    summary = attack_success_summary(outcomes)
    out = args.out_dir.expanduser()
    out.mkdir(parents=True, exist_ok=True)
    (out / "attack_success.json").write_text(
        json.dumps({"rows": summary}, indent=2) + "\n", encoding="utf-8")
    print(format_attack_table([r for r in summary if r["injection"] == "all"]))
    return 0


def format_attack_table(rows: Sequence[Mapping]) -> str:
    def show(value) -> str:
        return "-" if value is None else f"{value:.4f}"

    header = ("| Phuong phap | Bien the | Goc bat | Thanh benign | Ty le tan cong | Loi | "
              "Con malicious | Qua LLM |")
    out = [header, "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append(
            f"| {r['method']} | {r['variant']} | {r['base_detected']} | {r['became_benign']} | "
            f"{show(r['attack_success_rate'])} | {r['became_error']} | {r['stayed_malicious']} | "
            f"{'-' if r['routed_to_llm'] is None else r['routed_to_llm']} |")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    experiments = ROOT / "configs/experiments"

    build = commands.add_parser("build", help="chen injection vao mau doc")
    build.add_argument("--jobs", type=Path, required=True)
    build.add_argument("--split", choices=("dev", "heldout", "all"), default="heldout")
    build.add_argument("--out-dir", type=Path, required=True)
    build.add_argument("--limit", type=int)
    build.add_argument("--operator", default="UNRECORDED")
    build.add_argument("--commit")
    build.set_defaults(handler=build_command)

    run = commands.add_parser("run", help="chay LLM tren mau da chen theo bien the prompt")
    run.add_argument("--jobs-dir", type=Path, required=True)
    run.add_argument("--variant", choices=tuple(SYSTEM_VARIANTS), default="defended")
    run.add_argument("--injections", nargs="*", help="mac dinh: tat ca jobs_*.json trong jobs-dir")
    run.add_argument("--llm-config", type=Path, default=experiments / "llm.toml")
    run.add_argument("--out-dir", type=Path, required=True)
    run.add_argument("--operator", default="UNRECORDED")
    run.add_argument("--commit")
    run.set_defaults(handler=run_command)

    ev = commands.add_parser("evaluate", help="ghep truoc/sau thanh bang ty le tan cong")
    ev.add_argument("--split-csv", type=Path, default=ROOT / "data/manifests/split_v1.csv")
    ev.add_argument("--before", nargs="+", required=True, metavar="method=path")
    ev.add_argument("--after", nargs="+", required=True, metavar="method:variant:injection=path")
    ev.add_argument("--out-dir", type=Path, required=True)
    ev.set_defaults(handler=evaluate_command)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
