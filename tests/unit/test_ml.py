"""Kiem tra mo hinh hoc may co so tren du lieu gia (khong dung ma doc that)."""

import csv

import numpy as np
import pytest

from kltn.baselines.ml import FEATURE_SETS, choose_threshold, load_dataset, metrics, run
from kltn.features.schema import FEATURE_NAMES, FEATURE_SCHEMA_VERSION


def write_data(tmp_path, n=240):
    rng = np.random.default_rng(0)
    feats, split = tmp_path / "features.csv", tmp_path / "split.csv"
    with (
        feats.open("w", newline="", encoding="utf-8") as f,
        split.open("w", newline="", encoding="utf-8") as g,
    ):
        fw = csv.DictWriter(f, ["sample_id", "schema_version", *FEATURE_NAMES])
        sw = csv.DictWriter(g, ["sample_id", "ecosystem", "label", "date", "cluster_id", "split"])
        fw.writeheader()
        sw.writeheader()
        for i in range(n):
            mal = i % 2
            eco = "npm" if i % 4 < 2 else "pypi"
            row = {name: 0 for name in FEATURE_NAMES}
            row["n_network"] = int(rng.integers(1, 5)) if mal else 0  # tin hieu that
            row["n_files"] = int(rng.integers(1, 50))  # nhieu
            row["has_repository"] = 1 - mal  # thien lech chon mau: khong duoc dung
            fw.writerow({"sample_id": f"s{i}", "schema_version": FEATURE_SCHEMA_VERSION, **row})
            part = "train" if i < n * 0.6 else "val" if i < n * 0.8 else "test"
            sw.writerow(
                {
                    "sample_id": f"s{i}",
                    "ecosystem": eco,
                    "label": "malicious" if mal else "benign",
                    "date": "2025-01-01",
                    "cluster_id": f"c{i}",
                    "split": part,
                }
            )
    return feats, split


def test_feature_sets_exclude_biased_and_label():
    assert "has_repository" not in FEATURE_SETS["main"]
    assert "n_files" in FEATURE_SETS["main"] and "n_files" not in FEATURE_SETS["no_size"]


def test_load_dataset_joins_split(tmp_path):
    ds = load_dataset(*write_data(tmp_path))
    assert ds.X.shape == (240, len(FEATURE_SETS["main"]) + 1)
    assert set(ds.splits) == {"train", "val", "test"}
    assert "has_repository" not in ds.feature_names


def test_metrics_and_threshold():
    y = np.array([0, 0, 1, 1])
    s = np.array([0.1, 0.4, 0.35, 0.9])
    m = metrics(y, s, 0.5)
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (1, 0, 1, 2)
    assert choose_threshold(y, s) == pytest.approx(0.35)


@pytest.mark.parametrize("model", ["lr", "rf"])
def test_run_locks_test_split(tmp_path, model):
    ds = load_dataset(*write_data(tmp_path))
    res = run(ds, model, "r1", importance=False)
    assert res["test"] is None
    assert {p["split"] for p in res["predictions"]} == {"val"}
    assert res["val"]["all"]["f1"] > 0.9
    p = res["predictions"][0]
    assert {"sample_id", "method", "run_id", "status", "label", "score", "evidence"} <= set(p)
    final = run(ds, model, "r2", final=True, importance=False)
    assert final["test"]["all"]["n"] == 48
    # nguong chi phu thuoc validation (sai so lam tron do RF chay song song)
    assert final["threshold"] == pytest.approx(res["threshold"])


def test_importance_finds_signal(tmp_path):
    ds = load_dataset(*write_data(tmp_path))
    res = run(ds, "rf", "r1")
    assert res["importance"][0]["feature"] == "n_network"
