"""Huan luyen mo hinh hoc may co so (LR / RF / XGBoost) va danh gia tren VALIDATION.

Chay tu ~/kltn-team (chi doc CSV dac trung, khong dung toi ma doc):
  python scripts/train_ml.py                          # 3 mo hinh, bo dac trung chinh
  python scripts/train_ml.py --feature-set no_size    # ablation: bo nhom kich thuoc

Tap test bi KHOA: chi danh gia khi them --final (chi dung sau khi GVHD chot split va
moi lua chon da co dinh). Ket qua ghi vao artifacts/predictions/ml/<run_id>/ (khong len Git):
  metrics.json, predictions_<method>.jsonl, importance_<method>.csv, config.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kltn.baselines.ml import FEATURE_SETS, SEED, load_dataset, run  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git_commit() -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def fmt(m: dict) -> str:
    auc = f"{m['pr_auc']:.3f}" if m["pr_auc"] is not None else "  -  "
    return (
        f"P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f} "
        f"FPR={m['fpr']:.3f} PR-AUC={auc} (n={m['n']})"
    )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--features", type=Path, default=Path("data/processed/features.csv"))
    ap.add_argument("--split", type=Path, default=Path("data/manifests/split_v0_provisional.csv"))
    ap.add_argument("--models", default="lr,rf,xgb")
    ap.add_argument("--feature-set", default="main", choices=sorted(FEATURE_SETS))
    ap.add_argument("--out-root", type=Path, default=Path("artifacts/predictions/ml"))
    ap.add_argument("--no-importance", action="store_true")
    ap.add_argument(
        "--final",
        action="store_true",
        help="Mo khoa tap test (chi dung mot lan, khi moi thu da chot)",
    )
    args = ap.parse_args(argv)

    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"ml-{args.feature_set}-{stamp}" + ("-final" if args.final else "")
    out = args.out_root / run_id
    out.mkdir(parents=True, exist_ok=True)
    ds = load_dataset(args.features, args.split, args.feature_set)
    config = {
        "run_id": run_id,
        "commit": git_commit(),
        "seed": SEED,
        "feature_set": args.feature_set,
        "features": ds.feature_names,
        "split_file": str(args.split),
        "split_sha256": sha256(args.split),
        "features_sha256": sha256(args.features),
        "final": args.final,
    }
    (out / "config.json").write_text(json.dumps(config, indent=2), encoding="utf-8")

    n = {s: int((ds.splits == s).sum()) for s in ("train", "val", "test")}
    print(f"Run {run_id}: {len(ds.feature_names)} dac trung ({args.feature_set}), mau {n}")
    if args.final:
        print("CANH BAO: dang danh gia tren TAP TEST (--final).")
    summary = {}
    for name in args.models.split(","):
        res = run(ds, name.strip(), run_id, final=args.final, importance=not args.no_importance)
        method = res["method"]
        with (out / f"predictions_{method}.jsonl").open("w", encoding="utf-8", newline="\n") as f:
            for p in res.pop("predictions"):
                f.write(json.dumps(p, ensure_ascii=False) + "\n")
        if "importance" in res:
            with (out / f"importance_{method}.csv").open("w", encoding="utf-8") as f:
                f.write("feature,mean,std\n")
                for r in res["importance"]:
                    f.write(f"{r['feature']},{r['mean']:.6f},{r['std']:.6f}\n")
        summary[method] = res
        print(f"\n== {method}  (nguong chon tren val: {res['threshold']:.4f})")
        for part in ("val", "test") if args.final else ("val",):
            for scope in ("all", "npm", "pypi"):
                print(f"  {part:4s} {scope:4s} {fmt(res[part][scope])}")
        if "importance" in res:
            top = ", ".join(f"{r['feature']} ({r['mean']:.3f})" for r in res["importance"][:5])
            print(f"  top dac trung (permutation, val): {top}")
    (out / "metrics.json").write_text(
        json.dumps(
            {k: {kk: vv for kk, vv in v.items() if kk != "importance"} for k, v in summary.items()},
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"\nDa ghi ket qua vao {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
