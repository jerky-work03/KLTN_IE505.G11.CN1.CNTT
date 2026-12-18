"""Task 48: chon nguong sang loc cho pipeline ML -> LLM tren VALIDATION.

Chay tu ~/kltn-team (chi doc CSV dac trung va file split):
  python scripts/select_screening_threshold.py            # muc tieu recall 0,98 (dat truoc)

Mo hinh: mo hinh chinh cua task 45 (configs/experiments/random_forest.toml, main_model=true).
Dau ra:
  results/tables/screening_threshold_val.csv   nguong o cac muc recall 0,95/0,98/0,99/1,0
  results/figures/screening_curve_val.png      recall sang loc theo ti le goi phai gui LLM
  results/screening_threshold.json             nguong da chon + quy tac (dien vao hybrid.toml, T49)
  artifacts/screening/<run_id>/                diem validation tung goi, goi doc bi bo sot (ngoai Git)
Khong dung tap test.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kltn.baselines.ml import load_dataset, make_model
from kltn.baselines.screening import (
    TARGETS,
    choose_threshold,
    curve,
    screening_stats,
)

MODEL_KEY = {"random_forest": "rf", "xgboost": "xgb"}


def load_ml_config(path: Path) -> tuple[str, dict, str]:
    cfg = tomllib.loads(path.read_text(encoding="utf-8"))
    if cfg.get("status") != "selected" or "params" not in cfg:
        raise SystemExit(f"{path} chua duoc chon (chay scripts/tune_ml.py --write-config truoc)")
    return MODEL_KEY[cfg["method"]], cfg["params"], cfg.get("feature_set", "main")


def plot(rows_all: list[dict], chosen: dict, out: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    xs = [r["routed_frac"] * 100 for r in rows_all]
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.plot(xs, [r["recall"] * 100 for r in rows_all], label="Chung", color="#4C72B0")
    ax.plot(
        xs, [r["recall_npm"] * 100 for r in rows_all], label="npm", color="#DD8452", linestyle="--"
    )
    ax.plot(
        xs, [r["recall_pypi"] * 100 for r in rows_all], label="PyPI", color="#55A868", linestyle=":"
    )
    ax.scatter(
        [chosen["routed_frac"] * 100],
        [chosen["recall"] * 100],
        color="#C44E52",
        zorder=3,
        label=f"Ngưỡng chọn {chosen['threshold']:.3f}",
    )
    ax.set_xlabel("Tỉ lệ gói phải gửi sang LLM (%)")
    ax.set_ylabel("Tỉ lệ gói độc được giữ lại sau sàng lọc (%)")
    ax.set_title("Đường cong sàng lọc ML trên validation")
    ax.set_ylim(80, 100.5)
    ax.grid(alpha=0.3)
    ax.legend(loc="lower right")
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
    ap.add_argument(
        "--ml-config", type=Path, default=Path("configs/experiments/random_forest.toml")
    )
    ap.add_argument(
        "--target",
        type=float,
        default=0.98,
        help="Recall sang loc toi thieu (dat truoc, mac dinh 0,98)",
    )
    ap.add_argument(
        "--table", type=Path, default=Path("results/tables/screening_threshold_val.csv")
    )
    ap.add_argument("--figure", type=Path, default=Path("results/figures/screening_curve_val.png"))
    ap.add_argument("--decision", type=Path, default=Path("results/screening_threshold.json"))
    ap.add_argument("--out-root", type=Path, default=Path("artifacts/screening"))
    args = ap.parse_args(argv)

    model_key, params, feature_set = load_ml_config(args.ml_config)
    ds = load_dataset(args.features, args.split, feature_set)
    train, val = ds.splits == "train", ds.splits == "val"
    method, model = make_model(model_key, params)
    model.fit(ds.X[train], ds.y[train])
    score = model.predict_proba(ds.X[val])[:, 1]
    y, eco = ds.y[val], ds.ecosystems[val]
    ids = [s for s, v in zip(ds.sample_ids, val, strict=True) if v]

    run_id = "screen-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    print(f"Run {run_id}: {method} {params}, validation {len(y)} goi ({int(y.sum())} doc)")
    rows = curve(y, score, eco, TARGETS)
    t = choose_threshold(y, score, args.target)
    chosen = screening_stats(y, score, eco, t)

    print(
        "\n| Recall muc tieu | Nguong | Recall | Gui LLM | Goi lanh gui LLM | Bo sot npm | Bo sot PyPI |"
    )
    print("|---|---|---|---|---|---|---|")
    for r in rows:
        print(
            f"| {r['target_recall']:.2f} | {r['threshold']:.4f} | {r['recall']:.3f} "
            f"| {r['routed']}/{r['n']} ({r['routed_frac']:.1%}) "
            f"| {r['benign_routed']}/{r['benign_total']} ({r['benign_routed_frac']:.1%}) "
            f"| {r['mal_missed_npm']} | {r['mal_missed_pypi']} |"
        )
    print(
        f"\nNGUONG CHON (recall >= {args.target}): {t:.4f} -> gui LLM {chosen['routed_frac']:.1%} "
        f"so goi, bo sot {chosen['mal_missed']}/{chosen['mal_total']} goi doc "
        f"(npm {chosen['mal_missed_npm']}, PyPI {chosen['mal_missed_pypi']}); "
        f"giam {1 - chosen['routed_frac']:.1%} so lan goi LLM so voi gui moi goi"
    )

    args.table.parent.mkdir(parents=True, exist_ok=True)
    cols = [
        "target_recall",
        "threshold",
        "recall",
        "recall_npm",
        "recall_pypi",
        "routed",
        "routed_frac",
        "benign_routed",
        "benign_routed_frac",
        "mal_missed",
        "mal_missed_npm",
        "mal_missed_pypi",
        "n",
        "mal_total",
        "benign_total",
    ]
    with args.table.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({k: (f"{v:.4f}" if isinstance(v, float) else v) for k, v in r.items()})

    grid = sorted(set(np.round(score, 6)), reverse=True)
    plot([screening_stats(y, score, eco, g) for g in grid], chosen, args.figure)

    decision = {
        "task": "T48",
        "run_id": run_id,
        "selected_on": f"validation ({args.split.name})",
        "ml_config": str(args.ml_config),
        "method": method,
        "params": params,
        "rule": f"largest threshold with screening recall >= {args.target} (pooled npm+PyPI)",
        "threshold": round(t, 6),
        "below_threshold_rule": "benign",
        "ml_failure_rule": "route_to_llm",
        "llm_failure_status": "inconclusive",
        "val": chosen,
        "curve": rows,
        "note": "Dien threshold/below_threshold_rule/ml_failure_rule vao "
        "configs/experiments/hybrid.toml o T49 (can ca hai nguoi review).",
    }
    args.decision.parent.mkdir(parents=True, exist_ok=True)
    args.decision.write_text(json.dumps(decision, indent=2, ensure_ascii=False), encoding="utf-8")

    out = args.out_root / run_id
    out.mkdir(parents=True, exist_ok=True)
    with (out / "val_scores.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["sample_id", "ecosystem", "label", "score", "routed"])
        for sid, e, yy, s in zip(ids, eco, y, score, strict=True):
            w.writerow([sid, e, "malicious" if yy else "benign", f"{s:.6f}", int(s >= t)])
    missed = [sid for sid, yy, s in zip(ids, y, score, strict=True) if yy and s < t]
    (out / "missed_malicious_val.txt").write_text("\n".join(missed) + "\n", encoding="utf-8")
    print(f"\nDa ghi {args.table}, {args.figure}, {args.decision}, {out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
