"""Tinh chinh tham so mo hinh ML tren VALIDATION (task 45).

Quy tac dat truoc khi chay:
- Luoi nho, co dinh (21 cau hinh) de tranh "hoc thuoc" validation.
- Tieu chi chon: PR-AUC tren validation (khong phu thuoc nguong; nguong la viec cua task 48).
- Hoa nhau (chenh < 0,001): chon cau hinh dung truoc trong luoi (don gian hon).
- Mo hinh chinh cho pipeline: mo hinh co PR-AUC validation cao nhat sau tinh chinh.
- Khong dung tap test.
"""

from __future__ import annotations

import itertools
import time

from kltn.baselines.ml import Dataset, run

# Thu tu trong luoi: tu don gian den phuc tap (dung de pha hoa).
GRID: dict[str, dict[str, list]] = {
    "lr": {"C": [0.1, 1.0, 10.0]},
    "rf": {"n_estimators": [500], "min_samples_leaf": [1, 2, 5], "max_features": ["sqrt", 0.5]},
    "xgb": {"max_depth": [3, 5, 7], "n_estimators": [200, 600], "learning_rate": [0.05, 0.1]},
}
TIE = 1e-3


def iter_grid(model: str) -> list[dict]:
    keys = list(GRID[model])
    return [dict(zip(keys, vals, strict=True)) for vals in itertools.product(*GRID[model].values())]


def tune(ds: Dataset, models: list[str], run_id: str, log=print) -> list[dict]:
    """Fit moi cau hinh tren train, do tren validation. Tra ve danh sach dong ket qua."""
    rows = []
    for model in models:
        grid = iter_grid(model)
        for i, params in enumerate(grid, 1):
            t0 = time.perf_counter()
            res = run(ds, model, run_id, importance=False, params=params)
            v = res["val"]
            rows.append(
                {
                    "model": model,
                    "method": res["method"],
                    "order": i,
                    "params": params,
                    "pr_auc": v["all"]["pr_auc"],
                    "roc_auc": v["all"]["roc_auc"],
                    "f1": v["all"]["f1"],
                    "fpr": v["all"]["fpr"],
                    "recall": v["all"]["recall"],
                    "pr_auc_npm": v["npm"]["pr_auc"],
                    "pr_auc_pypi": v["pypi"]["pr_auc"],
                    "threshold": res["threshold"],
                    "seconds": time.perf_counter() - t0,
                }
            )
            log(
                f"  {model} {i}/{len(grid)} {params}: PR-AUC {v['all']['pr_auc']:.4f}, "
                f"F1 {v['all']['f1']:.3f}, FPR {v['all']['fpr']:.3f}"
            )
    return rows


def select_best(rows: list[dict]) -> dict[str, dict]:
    """Cau hinh tot nhat cho tung mo hinh theo PR-AUC; hoa -> cau hinh dung truoc."""
    best: dict[str, dict] = {}
    for r in rows:
        cur = best.get(r["model"])
        if cur is None or r["pr_auc"] > cur["pr_auc"] + TIE:
            best[r["model"]] = r
    return best


def select_main(best: dict[str, dict]) -> dict:
    """Mo hinh chinh: PR-AUC cao nhat; hoa -> FPR thap hon."""
    return max(best.values(), key=lambda r: (round(r["pr_auc"] / TIE), -r["fpr"]))
