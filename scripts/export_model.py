"""Xuat mo hinh Random Forest da chon thanh file .npz cho lenh ``kltn scan`` (T62).

    PYTHONPATH=src python scripts/export_model.py --features data/processed/features.csv

Fit tren train cua split_v1 voi tham so trong random_forest.toml, giong run_hybrid.py score.
Kiem tra lai tren validation: diem doc tu file phai trung voi scikit-learn, va so goi vuot nguong
phai trung voi results/screening_threshold.json. Khong dung tap test. File .npz nam ngoai Git.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from kltn.baselines import forest
from kltn.baselines.ml import load_dataset, make_model


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--features", type=Path, required=True)
    parser.add_argument("--split", type=Path, default=ROOT / "data/manifests/split_v1.csv")
    parser.add_argument("--ml-config", type=Path,
                        default=ROOT / "configs/experiments/random_forest.toml")
    parser.add_argument("--screening", type=Path,
                        default=ROOT / "results/screening_threshold.json")
    parser.add_argument("--out", type=Path, default=ROOT / "artifacts/models/random_forest.npz")
    args = parser.parse_args(argv)

    config = tomllib.loads(args.ml_config.read_text(encoding="utf-8"))
    if config.get("status") != "selected" or config.get("method") != "random_forest":
        print(f"{args.ml_config} khong phai Random Forest da chon.", file=sys.stderr)
        return 2
    data = load_dataset(args.features, args.split, config["feature_set"])
    _, model = make_model("rf", config["params"])
    train, val = data.splits == "train", data.splits == "val"
    model.fit(data.X[train], data.y[train])
    meta = {"method": "ml_rf", "params": config["params"], "seed": config["seed"],
            "feature_schema": config["feature_schema"], "feature_set": config["feature_set"],
            "feature_names": data.feature_names, "train_samples": int(train.sum()),
            "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "features_sha256": sha256_file(args.features),
            "split_sha256": sha256_file(args.split),
            "ml_config_sha256": sha256_file(args.ml_config)}
    forest.save(forest.from_sklearn(model, meta), args.out)

    loaded = forest.load(args.out)
    expected = model.predict_proba(data.X[val])[:, 1]
    scores = [loaded.score_vector(x) for x in data.X[val]]
    difference = max(abs(a - b) for a, b in zip(scores, expected, strict=True))
    screening = json.loads(args.screening.read_text(encoding="utf-8"))
    routed = sum(s >= screening["threshold"] for s in scores)
    print(f"Lech lon nhat so voi scikit-learn: {difference:.1e}")
    print(f"Goi validation vuot nguong {screening['threshold']}: {routed} "
          f"(T48: {screening['val']['routed']})")
    if difference > 1e-6 or routed != screening["val"]["routed"]:
        args.out.unlink()
        print("Khong khop ket qua da chot, da xoa file mo hinh.", file=sys.stderr)
        return 1
    print(f"Da ghi {args.out} ({args.out.stat().st_size / 1e6:.1f} MB, "
          f"sha256 {sha256_file(args.out)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
