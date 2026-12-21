"""Kiem tra tinh chinh tham so tren du lieu gia (khong dung ma doc that)."""

from test_ml import write_data

from kltn.baselines.ml import load_dataset
from kltn.baselines.tuning import GRID, iter_grid, select_best, select_main, tune


def test_grid_is_small_and_fixed():
    assert len(iter_grid("lr")) == 3
    assert len(iter_grid("rf")) == 6
    assert len(iter_grid("xgb")) == 12
    assert iter_grid("xgb")[0] == {"max_depth": 3, "n_estimators": 200, "learning_rate": 0.05}
    assert set(GRID) == {"lr", "rf", "xgb"}


def test_select_best_prefers_earlier_on_tie_and_main_by_pr_auc():
    rows = [
        {"model": "rf", "pr_auc": 0.9500, "fpr": 0.05, "order": 1},
        {"model": "rf", "pr_auc": 0.9505, "fpr": 0.04, "order": 2},  # hoa (< 0,001)
        {"model": "rf", "pr_auc": 0.9600, "fpr": 0.06, "order": 3},
        {"model": "lr", "pr_auc": 0.9000, "fpr": 0.01, "order": 1},
    ]
    best = select_best(rows)
    assert best["rf"]["order"] == 3 and best["lr"]["order"] == 1
    assert select_main(best)["model"] == "rf"


def test_tune_runs_on_validation_only(tmp_path):
    ds = load_dataset(*write_data(tmp_path))
    rows = tune(ds, ["lr"], "t1", log=lambda *a: None)
    assert len(rows) == 3
    assert all(r["pr_auc"] > 0.9 for r in rows)
    assert {"model", "params", "pr_auc", "f1", "fpr", "threshold"} <= set(rows[0])
