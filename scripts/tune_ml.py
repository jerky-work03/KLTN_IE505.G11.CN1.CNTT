"""Task 45: tinh chinh tham so ML tren VALIDATION, chot mo hinh chinh, ve bieu do importance.

Chay tu ~/kltn-team (chi doc CSV dac trung va file split):
  python scripts/tune_ml.py                 # 21 cau hinh, ~5-15 phut tren VM 2 CPU
  python scripts/tune_ml.py --write-config  # ghi tham so da chon vao configs/experiments/

Dau ra:
  results/tables/ml_tuning_val.csv          bang moi cau hinh (dua vao bao cao, len Git)
  results/figures/ml_feature_importance.png bieu do importance: bo day du vs bo khong kich thuoc
  artifacts/tuning/<run_id>/                ket qua tho (ngoai Git)
Tap test khong duoc dung o buoc nay.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kltn.baselines.ml import SEED, load_dataset, run
from kltn.baselines.tuning import GRID, select_best, select_main, tune
from kltn.features.schema import FEATURE_SCHEMA_VERSION

CONFIG_FILE = {"xgb": "xgboost.toml", "rf": "random_forest.toml"}
CONFIG_METHOD = {"xgb": "xgboost", "rf": "random_forest"}


def toml_value(v) -> str:
    return json.dumps(v) if isinstance(v, str) else repr(v)


def write_config(path: Path, model: str, row: dict, run_id: str, split: Path, is_main: bool):
    lines = [
        'status = "selected"',
        f'method = "{CONFIG_METHOD[model]}"',
        f'feature_schema = "{FEATURE_SCHEMA_VERSION}"',
        'feature_set = "main"',
        "metadata_enabled = true",
        f"main_model = {'true' if is_main else 'false'}",
        f'selected_on = "validation ({split.name})"',
        'selection_metric = "pr_auc"',
        f'selection_run = "{run_id}"',
        f"seed = {SEED}",
        f"val_pr_auc = {row['pr_auc']:.4f}",
        "# Chon bang scripts/tune_ml.py (task 45). Nguong quyet dinh chon o task 48.",
        "",
        "[params]",
        *(f"{k} = {toml_value(v)}" for k, v in row["params"].items()),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def plot_importance(full: list[dict], no_size: list[dict], title: str, out: Path, top: int = 15):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 2, figsize=(12, 6))
    for ax, imp, sub in (
        (axes[0], full, "Bộ đặc trưng đầy đủ"),
        (axes[1], no_size, "Bỏ nhóm kích thước"),
    ):
        rows = imp[:top][::-1]
        ax.barh(
            [r["feature"] for r in rows],
            [r["mean"] for r in rows],
            xerr=[r["std"] for r in rows],
            color="#4C72B0",
            ecolor="#999999",
        )
        ax.set_title(sub)
        ax.set_xlabel("Mức giảm PR-AUC khi xáo trộn đặc trưng (validation)")
        ax.axvline(0, color="#666666", linewidth=0.8)
    fig.suptitle(title)
    fig.tight_layout()
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=150)
    plt.close(fig)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--features", type=Path, default=Path("data/processed/features.csv"))
    ap.add_argument("--split", type=Path, default=Path("data/manifests/split_v1.csv"))
    ap.add_argument("--models", default="lr,rf,xgb")
    ap.add_argument("--out-root", type=Path, default=Path("artifacts/tuning"))
    ap.add_argument("--table", type=Path, default=Path("results/tables/ml_tuning_val.csv"))
    ap.add_argument(
        "--figure", type=Path, default=Path("results/figures/ml_feature_importance.png")
    )
    ap.add_argument("--write-config", action="store_true")
    ap.add_argument("--config-dir", type=Path, default=Path("configs/experiments"))
    args = ap.parse_args(argv)
    models = [m.strip() for m in args.models.split(",")]

    run_id = "tune-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = args.out_root / run_id
    out.mkdir(parents=True, exist_ok=True)
    ds = load_dataset(args.features, args.split, "main")
    n = {s: int((ds.splits == s).sum()) for s in ("train", "val", "test")}
    n_cfg = sum(len(list(_product(GRID[m]))) for m in models)
    print(f"Run {run_id}: {n_cfg} cau hinh, mau {n} (test KHONG dung)")

    rows = tune(ds, models, run_id)
    best = select_best(rows)
    main_row = select_main(best)

    args.table.parent.mkdir(parents=True, exist_ok=True)
    with args.table.open("w", newline="", encoding="utf-8") as f:
        cols = [
            "model",
            "params",
            "pr_auc",
            "roc_auc",
            "f1",
            "fpr",
            "recall",
            "pr_auc_npm",
            "pr_auc_pypi",
            "threshold",
            "seconds",
            "selected",
        ]
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        for r in rows:
            sel = "main" if r is main_row else "best" if r is best[r["model"]] else ""
            w.writerow(
                {
                    **{k: (f"{v:.4f}" if isinstance(v, float) else v) for k, v in r.items()},
                    "params": json.dumps(r["params"]),
                    "selected": sel,
                }
            )

    print("\nCau hinh tot nhat tung mo hinh (PR-AUC validation):")
    for m, r in best.items():
        mark = "  <- MO HINH CHINH" if r is main_row else ""
        print(
            f"  {r['method']:7s} {r['params']}: PR-AUC {r['pr_auc']:.4f}, F1 {r['f1']:.3f}, "
            f"FPR {r['fpr']:.3f}{mark}"
        )

    # importance cua mo hinh chinh: bo day du va bo khong kich thuoc (cung tham so)
    imp = {}
    for fs in ("main", "no_size"):
        d = ds if fs == "main" else load_dataset(args.features, args.split, fs)
        res = run(d, main_row["model"], run_id, params=main_row["params"])
        imp[fs] = res["importance"]
        print(
            f"  {fs}: PR-AUC val {res['val']['all']['pr_auc']:.4f}, top 5: "
            + ", ".join(r["feature"] for r in res["importance"][:5])
        )
    plot_importance(
        imp["main"],
        imp["no_size"],
        f"Độ quan trọng đặc trưng (permutation) - {main_row['method']} {main_row['params']}",
        args.figure,
    )

    meta = {
        "run_id": run_id,
        "split": str(args.split),
        "split_sha256": hashlib.sha256(args.split.read_bytes()).hexdigest(),
        "features_sha256": hashlib.sha256(args.features.read_bytes()).hexdigest(),
        "grid": {m: GRID[m] for m in models},
        "rows": rows,
        "best": {m: r["params"] for m, r in best.items()},
        "main": {"model": main_row["model"], "params": main_row["params"]},
        "importance": imp,
    }
    (out / "tuning.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    if args.write_config:
        for m, r in best.items():
            if m in CONFIG_FILE:
                write_config(
                    args.config_dir / CONFIG_FILE[m], m, r, run_id, args.split, r is main_row
                )
        print(f"Da ghi tham so vao {args.config_dir}/{{xgboost,random_forest}}.toml")
    print(f"\nDa ghi {args.table}, {args.figure}, {out}/tuning.json")
    return 0


def _product(grid: dict):
    import itertools

    return itertools.product(*grid.values())


if __name__ == "__main__":
    sys.exit(main())
