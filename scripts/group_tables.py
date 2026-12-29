"""Bang tong hop T50-T53 tu ket qua da co (khong goi LLM, khong mo goi).

Validation, ca 1.205 goi:
  python scripts/group_tables.py
Validation, 200 goi chung cua T46 (lay file tu nhanh cua Hieu neu chua merge):
  git show origin/hieu/W09-llm-eval:data/manifests/llm_val_200.csv > data/interim/llm_val_200.csv
  python scripts/group_tables.py --samples data/interim/llm_val_200.csv --tag val200
Them LLM/pipeline (file predictions cua Hieu, moi dong co sample_id va status):
  --extra "LLM zero_shot=<llm_results.jsonl>@zero_shot" --extra "Pipeline=<predictions.jsonl>"
Loai goi sai nhan (T46): --exclude data/manifests/label_exclusions.csv
Test (chi khi moi lua chon da chot): --part test --final --ml-scores <diem test>

Quy tac (deu chon tren validation): ML mot minh = nguong F1 cao nhat tren diem validation;
GuardDog = decision_rule trong configs/experiments/guarddog.toml; sang loc = T48.
"""

from __future__ import annotations

import argparse
import csv
import glob
import json
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kltn.evaluation.compare import load_exclusions, load_guarddog, load_truth, match_key
from kltn.evaluation.group_tables import (
    PREVALENCES,
    category_table,
    f1_threshold,
    method_table,
    ml_flags,
    routing_table,
)


def latest(pattern: str) -> Path | None:
    files = sorted(glob.glob(pattern))
    return Path(files[-1]) if files else None


def read_scores(path: Path) -> dict[str, float]:
    with path.open(encoding="utf-8", newline="") as f:
        return {match_key(r["sample_id"]): float(r["score"]) for r in csv.DictReader(f)}


def read_extra(spec: str, truth: dict) -> tuple[str, dict]:
    """``ten=duong_dan[@strategy]``: jsonl co sample_id, status (+ strategy neu loc)."""
    name, _, rest = spec.partition("=")
    path, _, strategy = rest.partition("@")
    flags: dict[str, bool | None] = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            if strategy and r.get("strategy") != strategy:
                continue
            k = match_key(r["sample_id"])
            if k in truth:  # dong sau ghi de dong truoc (chay tiep)
                flags[k] = {"malicious": True, "benign": False}.get(r.get("status"))
    return name, flags


def fmt(v) -> str:
    return f"{v:.3f}" if isinstance(v, float) else str(v)


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(
            [{k: (f"{v:.4f}" if isinstance(v, float) else v) for k, v in r.items()} for r in rows]
        )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--split", type=Path, default=Path("data/manifests/split_v1.csv"))
    ap.add_argument("--part", default="val", choices=["val", "test"])
    ap.add_argument("--final", action="store_true")
    ap.add_argument("--samples", type=Path, help="CSV danh sach goi con (cot sample_id)")
    ap.add_argument("--exclude", type=Path, help="CSV goi sai nhan bi loai (sample_id, reason)")
    ap.add_argument("--tag", help="ten bang (mac dinh = part)")
    ap.add_argument(
        "--ml-val-scores",
        type=Path,
        help="diem RF tren validation (mac dinh: val_scores.csv moi nhat cua T48)",
    )
    ap.add_argument("--ml-scores", type=Path, help="diem RF cua part (mac dinh = diem validation)")
    ap.add_argument("--decision", type=Path, default=Path("results/screening_threshold.json"))
    ap.add_argument("--guarddog", type=Path, default=Path("data/external/guarddog_val_slim.jsonl"))
    ap.add_argument(
        "--guarddog-config", type=Path, default=Path("configs/experiments/guarddog.toml")
    )
    ap.add_argument("--index", type=Path, default=Path("data/processed/samples_index.csv"))
    ap.add_argument("--extra", action="append", default=[], help="ten=duong_dan[@strategy]")
    ap.add_argument("--out-dir", type=Path, default=Path("results/tables"))
    args = ap.parse_args(argv)
    if args.part == "test" and not args.final:
        ap.error("tap test bi khoa: them --final khi moi lua chon da chot")

    truth = load_truth(args.split, args.part)
    if args.samples:
        with args.samples.open(encoding="utf-8", newline="") as f:
            keep = {match_key(r["sample_id"]) for r in csv.DictReader(f)}
        missing = keep - set(truth)
        if missing:
            raise SystemExit(f"{len(missing)} goi trong --samples khong thuoc {args.part}")
        truth = {k: v for k, v in truth.items() if k in keep}
    if args.exclude:
        excluded = load_exclusions(args.exclude, args.split)
        dropped = sorted(k for k in truth if k in excluded)
        truth = {k: v for k, v in truth.items() if k not in excluded}
        print(f"Loai {len(dropped)} goi sai nhan khoi bang: {', '.join(dropped) or 'khong co'}")
    tag = args.tag or args.part

    val_path = args.ml_val_scores or latest("artifacts/screening/*/val_scores.csv")
    if val_path is None:
        raise SystemExit("chua co diem ML validation: chay scripts/select_screening_threshold.py")
    val_truth = load_truth(args.split, "val")
    ml_t = f1_threshold(val_truth, read_scores(val_path))
    scores = read_scores(args.ml_scores) if args.ml_scores else read_scores(val_path)
    screen_t = json.loads(args.decision.read_text(encoding="utf-8"))["threshold"]

    rule = tomllib.loads(args.guarddog_config.read_text(encoding="utf-8"))["decision_rule"]
    min_risk = rule.split(">=")[1].strip()
    methods: dict[str, dict] = {}
    if args.guarddog.exists():
        methods[f"GuardDog (risk>={min_risk})"] = load_guarddog(args.guarddog, truth, min_risk)
    else:
        print(f"[canh bao] khong thay {args.guarddog}, bo qua GuardDog")
    methods[f"ML Random Forest (nguong {ml_t:.3f})"] = ml_flags(
        {k: v for k, v in scores.items() if k in truth}, ml_t
    )
    for spec in args.extra:
        name, flags = read_extra(spec, truth)
        methods[name] = flags

    n_mal = sum(v["label"] == "malicious" for v in truth.values())
    print(
        f"[{tag}] {len(truth)} goi ({n_mal} doc). Nguong ML mot minh {ml_t:.4f} "
        f"(F1 cao nhat tren validation, {val_path}); nguong sang loc {screen_t}"
    )

    m_rows = method_table(truth, methods)
    print("\nT50/T52 - Chi so tung phuong phap")
    print(
        "| Phuong phap | Pham vi | TP | FN | FP | TN | Precision | Recall | F1 | FPR | Lanh chua KL |"
    )
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for r in m_rows:
        print(
            f"| {r['method']} | {r['ecosystem']} | {r['tp']} | {r['fn']} | {r['fp']} | "
            f"{r['tn']} | {fmt(r['precision'])} | {fmt(r['recall'])} | {fmt(r['f1'])} | "
            f"{fmt(r['fpr'])} | {r['benign_missing']} |"
        )
    write_csv(args.out_dir / f"{tag}_methods.csv", m_rows)

    r_rows = routing_table(truth, scores, screen_t)
    print(f"\nT51 - Buoc sang loc (nguong {screen_t})")
    head = " | ".join(f"Giam o ti le doc {p:g}" for p in PREVALENCES)
    print(f"| Pham vi | Gui LLM | Giu goi doc | Goi lanh bi gui | Giam so lan goi | {head} |")
    print("|---|---|---|---|---|" + "---|" * len(PREVALENCES))
    for r in r_rows:
        extra = " | ".join(f"{r[f'reduction_at_{p:g}']:.1%}" for p in PREVALENCES)
        print(
            f"| {r['scope']} | {r['routed']}/{r['n']} ({r['routed_frac']:.1%}) | "
            f"{r['mal_kept']}/{r['mal_total']} | {r['benign_routed']}/{r['benign_total']} "
            f"({r['benign_routed_frac']:.1%}) | {r['llm_call_reduction']:.1%} | {extra} |"
        )
    write_csv(args.out_dir / f"{tag}_routing.csv", r_rows)

    categories = {}
    if args.index.exists():
        with args.index.open(encoding="utf-8", newline="") as f:
            categories = {
                match_key(r["sample_id"]): r.get("category", "") for r in csv.DictReader(f)
            }
    methods_cat = {
        **methods,
        f"Sang loc ML (giu, nguong {screen_t})": ml_flags(
            {k: v for k, v in scores.items() if k in truth}, screen_t
        ),
    }
    c_rows = category_table(truth, categories, methods_cat)
    print("\nT53 - Goi doc bi bat theo loai tan cong")
    print("| He sinh thai | Loai | So goi | Phuong phap | Bat duoc | Recall |")
    print("|---|---|---|---|---|---|")
    for r in c_rows:
        print(
            f"| {r['ecosystem']} | {r['category']} | {r['n']} | {r['method']} | "
            f"{r['caught']} | {r['recall']:.3f} |"
        )
    write_csv(args.out_dir / f"{tag}_category.csv", c_rows)
    print(f"\nDa ghi {args.out_dir}/{tag}_methods.csv, _routing.csv, _category.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
