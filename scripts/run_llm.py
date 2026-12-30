"""Danh gia rieng LLM tren mot danh sach goi co dinh (task T46, T47; baseline LLM-only cua T50).

Buoc 1, chot danh sach goi truoc khi goi LLM (chi doc file split):

    PYTHONPATH=src python scripts/run_llm.py select --part val --per-group 50 \
      --out data/manifests/llm_val_200.csv
    PYTHONPATH=src python scripts/run_llm.py select --part test --all \
      --out data/manifests/llm_test_1230.csv

Buoc 2, chay tren VM:

    PYTHONPATH=src python scripts/run_llm.py run --samples data/manifests/llm_val_200.csv \
      --jobs ~/kltn-runs/guarddog-batch-6000-20261207/jobs.json \
      --strategies zero_shot,static_evidence --out-dir ~/kltn-runs/<run>

Buoc 3, tinh chi so (khong goi LLM); --scores va --guarddog them hybrid va GuardDog tren cung goi:

    PYTHONPATH=src python scripts/run_llm.py report --samples ... --out-dir ~/kltn-runs/<run>

Quy tac:
- Danh sach: moi (he sinh thai, nhan) lay ``per-group`` goi, moi cum gan trung toi da mot goi, theo
  thu tu hash cua cluster_id roi sample_id. Khong dung ket qua cua phuong phap nao.
  --all lay moi goi cua tap do, ke ca goi gan trung.
- Danh sach phai khop file split: khong the chay goi test duoi ten validation.
- Tap test bi khoa: can --final va chi chay dung prompt da chon trong llm.toml. few_shot can --examples (goi train da duoc hai nguoi duyet).
- Goi doc khong duoc ket luan tinh la bo sot; goi lanh tinh khong duoc ket luan dem rieng.
- Chay lai cung lenh de tiep tuc khi het quota. Output nam ngoai Git.
- Hai goi co prompt giong het chi goi LLM mot lan; goi thu hai van duoc ghi, voi ``reused_from``.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import statistics
import sys
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import run_hybrid as hybrid

from kltn.evaluation.compare import evaluate, load_exclusions, load_guarddog, match_key, mcnemar
from kltn.hybrid.pipeline import load_config, needs_llm
from kltn.llm.prompts import STRATEGIES
from kltn.llm.selector import SELECTOR_VERSION

FIELDS = ("sample_id", "ecosystem", "label", "cluster_id", "split")
FEW_SHOT_INTERVAL_S = 5.0  # longer prompts: stay under the free-tier tokens per minute
BOOTSTRAP_ROUNDS, SEED = 2000, 42


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def select_samples(rows: Sequence[Mapping], part: str, per_group: int) -> list[dict]:
    """``per_group`` packages per ecosystem and label, at most one per near-duplicate cluster."""
    chosen = []
    for ecosystem in ("npm", "pypi"):
        for label in ("malicious", "benign"):
            clusters: dict[str, dict] = {}
            group = [r for r in rows if (r["split"], r["ecosystem"], r["label"])
                     == (part, ecosystem, label)]
            for row in sorted(group, key=lambda r: _hash(match_key(r["sample_id"]))):
                clusters.setdefault(row["cluster_id"], row)
            if len(clusters) < per_group:
                raise ValueError(f"{part}/{ecosystem}/{label}: only {len(clusters)} clusters")
            for cluster in sorted(clusters, key=_hash)[:per_group]:
                chosen.append({name: clusters[cluster][name] for name in FIELDS})
    return chosen


def select_all(rows: Sequence[Mapping], part: str) -> list[dict]:
    """Every package of one split, near-duplicates included, in an order free of the input's."""
    chosen = [{name: row[name] for name in FIELDS} for row in rows if row["split"] == part]
    if not chosen:
        raise ValueError(f"{part}: no packages")
    return sorted(chosen, key=lambda r: (r["ecosystem"], r["label"], _hash(r["sample_id"])))


def check_split(samples: Sequence[Mapping], split: Path) -> None:
    """The list must agree with the split file, so a test package cannot pass as validation."""
    part = samples[0]["split"]
    known = hybrid.read_split(split, part)
    wrong = [r["sample_id"] for r in samples
             if known.get(match_key(r["sample_id"]), {}).get("label") != r["label"]]
    if wrong:
        raise ValueError(f"{len(wrong)} packages do not match {split.name} ({part}), "
                         f"for example {wrong[0]}")


def read_samples(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source))
    if not rows or len({match_key(r["sample_id"]) for r in rows}) != len(rows):
        raise ValueError(f"{path.name}: empty list or duplicate packages")
    if len({r["split"] for r in rows}) != 1:
        raise ValueError(f"{path.name}: packages must come from one split")
    return rows


def latest(records: Sequence[Mapping]) -> dict[str, dict[str, Mapping]]:
    """strategy -> match_key -> last record."""
    out: dict[str, dict[str, Mapping]] = {}
    for record in records:
        out.setdefault(record["strategy"], {})[match_key(record["sample_id"])] = record
    return out


def to_flags(records: Mapping[str, Mapping]) -> dict[str, bool | None]:
    return {key: {"malicious": True, "benign": False}.get(r["status"])
            for key, r in records.items()}


def hybrid_flags(llm: Mapping[str, bool | None], scores: Sequence[Mapping], config,
                 ) -> dict[str, bool | None]:
    """The hybrid decision on the same packages, from answers the LLM already gave."""
    out: dict[str, bool | None] = {}
    for prediction in scores:
        key = match_key(prediction["sample_id"])
        if key not in llm:
            continue
        if needs_llm(prediction, config):
            out[key] = llm[key]
        else:
            out[key] = False if config.below_threshold_rule == "benign" else None
    return out


def undecided_as_wrong(truth: Mapping[str, Mapping], flags: Mapping[str, bool | None],
                       ) -> dict[str, bool]:
    """McNemar skips packages without a verdict, which would favour a method that abstains."""
    return {key: info["label"] != "malicious" if flags.get(key) is None else flags[key]
            for key, info in truth.items()}


def f1_interval(truth: Mapping[str, Mapping], flags: Mapping[str, bool | None],
                rounds: int = BOOTSTRAP_ROUNDS) -> list[float]:
    """95% bootstrap interval of F1, resampling packages inside each ecosystem and label."""
    groups: dict[tuple, list[str]] = {}
    for key, info in truth.items():
        groups.setdefault((info["ecosystem"], info["label"]), []).append(key)
    rng, values = random.Random(SEED), []
    for _ in range(rounds):
        tp = fp = fn = 0
        for (_, label), keys in groups.items():
            for key in rng.choices(keys, k=len(keys)):
                flagged = flags.get(key) is True
                if label == "malicious":
                    tp += flagged
                    fn += not flagged
                else:
                    fp += flagged
        values.append(2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0.0)
    values.sort()
    return [round(values[int(rounds * 0.025)], 3), round(values[int(rounds * 0.975) - 1], 3)]


def cost_and_time(records: Sequence[Mapping]) -> dict:
    """Per package, over the answers used (T47).

    Answers reused from a package with the same prompt made no request, so they are counted in
    ``reused`` and left out of latency, tokens and cost. ``cost_usd_mean`` is per real request;
    ``cost_usd_per_package`` spreads the same total over every package, reused and unanswered
    ones included, which is the figure for estimating the cost of a scan.
    """
    total = sum(r["answered"] for r in records)
    answered = [r for r in records if r["answered"] and not r.get("reused_from")]
    if not answered:
        return {"answered": total}
    latency = sorted(r["latency_ms"] for r in answered)
    return {"answered": total, "reused": total - len(answered),
            "input_tokens_mean": round(statistics.fmean(r["input_tokens"] for r in answered)),
            "output_tokens_mean": round(statistics.fmean(r["output_tokens"] for r in answered)),
            "latency_ms_median": statistics.median(latency),
            "latency_ms_p95": latency[round(0.95 * (len(latency) - 1))],
            "cost_usd_mean": round(statistics.fmean(r["cost_usd"] for r in answered), 6),
            "cost_usd_total": round(sum(r["cost_usd"] for r in answered), 6),
            "cost_usd_per_package": round(sum(r["cost_usd"] for r in answered) / len(records), 6),
            "coverage_mean": round(statistics.fmean(r["coverage"] for r in answered), 3)}


def select_command(args: argparse.Namespace) -> int:
    with args.split.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source))
    chosen = (select_all(rows, args.part) if args.all
              else select_samples(rows, args.part, args.per_group))
    with args.out.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(chosen)
    print(f"Da ghi {len(chosen)} goi vao {args.out}")
    return 0


def _load_examples(path: Path, split: Path, jobs: Mapping[str, dict]) -> list:
    from kltn.data.archive import read_archive
    from kltn.llm.prompts import FewShotExample
    from kltn.llm.selector import SelectorConfig, select_files

    train = hybrid.read_split(split, "train")
    examples = []
    for item in json.loads(path.read_text(encoding="utf-8")):
        key = match_key(item["sample_id"])
        if key not in train or train[key]["label"] != item["answer"]["verdict"]:
            raise ValueError(f"{item['sample_id']}: not a training package with this label")
        job = jobs[key]
        selection = select_files(read_archive(job["archive_path"]), job["ecosystem"],
                                 SelectorConfig(max_tokens=1500, max_file_tokens=1500))
        examples.append(FewShotExample(job["ecosystem"], selection,
                                       json.dumps(item["answer"], ensure_ascii=False)))
    return examples


def run_command(args: argparse.Namespace) -> int:
    llm = tomllib.loads(args.llm_config.read_text(encoding="utf-8"))
    if llm["file_selector"] != f"selector-v{SELECTOR_VERSION}":
        print(f"llm.toml ghi {llm['file_selector']} nhung code la selector-v{SELECTOR_VERSION}.",
              file=sys.stderr)
        return 2
    samples = read_samples(args.samples)
    strategies = args.strategies.split(",")
    if set(strategies) - set(STRATEGIES):
        print(f"Kieu prompt phai thuoc {STRATEGIES}.", file=sys.stderr)
        return 2
    try:
        check_split(samples, args.split)
    except ValueError as exc:
        print(f"Danh sach khong hop le: {exc}", file=sys.stderr)
        return 2
    if samples[0]["split"] == "test" and not (args.final and strategies == [llm["prompt"]]):
        print("Tap test bi khoa: can --final va --strategies trung voi prompt da chon trong "
              f"llm.toml ({llm['prompt']}).", file=sys.stderr)
        return 2
    if ("few_shot" in strategies) != bool(args.examples):
        print("few_shot va --examples phai di cung nhau.", file=sys.stderr)
        return 2
    out = args.out_dir.expanduser()
    out.mkdir(parents=True, exist_ok=True)
    fixed = {"run_id": out.name, "part": samples[0]["split"], "model": llm["model"],
             "file_selector": llm["file_selector"], "samples": len(samples),
             "samples_sha256": hybrid.sha256_file(args.samples),
             "llm_config_sha256": hybrid.sha256_file(args.llm_config),
             "jobs_sha256": hybrid.sha256_file(args.jobs.expanduser())}
    config_path = out / "run_config.json"
    saved = json.loads(config_path.read_text(encoding="utf-8")) if config_path.exists() else {}
    if saved and {k: saved.get(k) for k in fixed} != fixed:
        print("Thu muc output thuoc cau hinh khac; dung --out-dir moi.", file=sys.stderr)
        return 2
    sessions = [*saved.get("sessions", []), {
        "strategies": strategies, "operator": args.operator,
        "project_commit": args.commit or hybrid._commit(),
        "examples_sha256": hybrid.sha256_file(args.examples) if args.examples else None}]
    config_path.write_text(json.dumps({**fixed, "sessions": sessions}, indent=2) + "\n",
                           encoding="utf-8")

    hybrid._load_dotenv(ROOT / ".env")
    jobs = {match_key(j["sample_id"]): j
            for j in json.loads(args.jobs.expanduser().read_text(encoding="utf-8"))}
    store = out / "llm_results.jsonl"
    try:
        examples = _load_examples(args.examples, args.split, jobs) if args.examples else ()
        ask = hybrid.make_asker(llm, jobs, store, out / "calls.jsonl", examples,
                                FEW_SHOT_INTERVAL_S if examples else 0.0)
    except ValueError as exc:
        print(f"Thieu cau hinh: {exc}", file=sys.stderr)
        return 2
    recorded = {(r["strategy"], match_key(r["sample_id"])) for r in hybrid.read_jsonl(store)
                if r["answered"]}
    # Hash order mixes labels and ecosystems, so a run cut by the quota is still balanced.
    for number, sample in enumerate(sorted(samples, key=lambda r: _hash(r["sample_id"])), 1):
        for strategy in strategies:
            record = ask(sample, strategy)
            key = (strategy, match_key(sample["sample_id"]))
            # A reused answer may come from another package with the same prompt: record it too.
            if not record.pop("cached", False) or key not in recorded:
                with store.open("a", encoding="utf-8", newline="\n") as stream:
                    stream.write(json.dumps(record, ensure_ascii=False) + "\n")
                if record["answered"]:
                    recorded.add(key)
            print(f"[{number}/{len(samples)}] {strategy:15} {record['status']:12} "
                  f"{record['reason'] or ''}", flush=True)
            if record["reason"] in hybrid.STOP_REASONS:
                print(f"Dung vi {record['reason']}. Chay lai cung lenh de tiep tuc.")
                return 3
    print("Xong.")
    return 0


def report_command(args: argparse.Namespace) -> int:
    samples = read_samples(args.samples)
    truth = {match_key(r["sample_id"]): r for r in samples}
    out = args.out_dir.expanduser()
    by_strategy = latest(hybrid.read_jsonl(out / "llm_results.jsonl"))
    excluded = load_exclusions(args.exclude, args.split) if args.exclude else {}
    dropped = {key: excluded[key] for key in truth if key in excluded}
    methods: dict[str, dict[str, bool | None]] = {}
    details = {}
    for strategy, records in by_strategy.items():
        if set(records) != set(truth):
            print(f"{strategy}: moi co {len(set(records) & set(truth))}/{len(truth)} goi, bo qua.")
            continue
        # The run must be complete first; only then are mislabelled packages left out.
        records = {key: r for key, r in records.items() if key not in dropped}
        methods[strategy] = to_flags(records)
        reasons: dict[str, int] = {}
        for record in records.values():
            if record["reason"]:
                reasons[record["reason"]] = reasons.get(record["reason"], 0) + 1
        details[strategy] = {**cost_and_time(list(records.values())), "undecided": reasons}
    truth = {key: r for key, r in truth.items() if key not in dropped}
    if args.exclude:
        print(f"Loai {len(dropped)} goi sai nhan: {', '.join(dropped) or 'khong co'}")
    llm_methods = list(methods)
    if args.scores:
        scores = hybrid.read_jsonl(args.scores.expanduser())
        if set(truth) - {match_key(s["sample_id"]) for s in scores}:
            print("File diem ML thieu goi trong danh sach.", file=sys.stderr)
            return 2
        config = load_config(args.hybrid_config)
        for strategy in llm_methods:
            methods[f"hybrid_{strategy}"] = hybrid_flags(methods[strategy], scores, config)
        routed = sum(needs_llm(s, config) for s in scores if match_key(s["sample_id"]) in truth)
        details["hybrid"] = {"llm_calls": routed, "of": len(truth)}
    if args.guarddog:
        methods["guarddog"] = load_guarddog(args.guarddog.expanduser(), truth, "suspicious")
    settled = {name: undecided_as_wrong(truth, flags) for name, flags in methods.items()}
    result = {"run_id": out.name, "part": samples[0]["split"], "samples": len(truth),
              "excluded": dropped,
              "metrics": {name: {scope: evaluate(truth, flags, None if scope == "all" else scope)
                                 for scope in ("all", "npm", "pypi")}
                          for name, flags in methods.items()},
              "f1_ci95": {name: f1_interval(truth, flags) for name, flags in methods.items()},
              "mcnemar": {f"{a} vs {b}": mcnemar(truth, settled[a], settled[b])
                          for i, a in enumerate(methods) for b in list(methods)[i + 1:]},
              "details": details, "total_spend": hybrid.total_spend(out / "calls.jsonl")}
    (out / "report.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("| Phuong phap | Pham vi | TP | FN | FP | TN | Precision | Recall | F1 | FPR "
          "| Lanh tinh chua ket luan |\n|---|---|---|---|---|---|---|---|---|---|---|")
    for name, scopes in result["metrics"].items():
        for scope, m in scopes.items():
            print(f"| {name} | {scope} | {m['tp']} | {m['fn']} | {m['fp']} | {m['tn']} "
                  f"| {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['fpr']:.3f} "
                  f"| {m['benign_missing']} |")
    print(json.dumps({k: result[k] for k in ("f1_ci95", "mcnemar", "details", "total_spend")},
                     indent=1))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    split, experiments = ROOT / "data/manifests/split_v1.csv", ROOT / "configs/experiments"

    select = commands.add_parser("select", help="chot danh sach goi")
    select.add_argument("--part", choices=("val", "test"), required=True)
    size = select.add_mutually_exclusive_group(required=True)
    size.add_argument("--per-group", type=int, help="so goi moi nhom, moi cum mot goi")
    size.add_argument("--all", action="store_true", help="moi goi cua tap")
    select.add_argument("--split", type=Path, default=split)
    select.add_argument("--out", type=Path, required=True)
    select.set_defaults(handler=select_command)

    run = commands.add_parser("run", help="goi LLM")
    run.add_argument("--samples", type=Path, required=True)
    run.add_argument("--jobs", type=Path, required=True)
    run.add_argument("--strategies", required=True, help="cach nhau bang dau phay")
    run.add_argument("--examples", type=Path, help="vi du few-shot da duyet")
    run.add_argument("--out-dir", type=Path, required=True)
    run.add_argument("--split", type=Path, default=split)
    run.add_argument("--llm-config", type=Path, default=experiments / "llm.toml")
    run.add_argument("--operator", default="UNRECORDED")
    run.add_argument("--commit", help="commit cua code khi chay ngoai Git")
    run.add_argument("--final", action="store_true")
    run.set_defaults(handler=run_command)

    report = commands.add_parser("report", help="tinh chi so")
    report.add_argument("--samples", type=Path, required=True)
    report.add_argument("--out-dir", type=Path, required=True)
    report.add_argument("--scores", type=Path, help="diem ML tu run_hybrid.py score")
    report.add_argument("--hybrid-config", type=Path, default=experiments / "hybrid.toml")
    report.add_argument("--guarddog", type=Path)
    report.add_argument("--exclude", type=Path, help="CSV goi sai nhan bi loai (sample_id, reason)")
    report.add_argument("--split", type=Path, default=split)
    report.set_defaults(handler=report_command)
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
