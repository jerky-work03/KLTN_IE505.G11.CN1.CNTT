"""Mo hinh hoc may co so (LR, Random Forest, XGBoost) tren dac trung tinh.

Nguyen tac (docs/development.md):
- Chi fit mo hinh tren train; nguong quyet dinh va moi lua chon chi dung validation.
- Tap test bi khoa: chi tinh khi goi ro ``final=True`` (sau khi da chot moi thu).
- Nhom ``selection_biased`` (has_repository) khong dung trong mo hinh chinh.
- Ket qua ghi dang predictions.jsonl giong GuardDog/LLM de so sanh cung mot cach.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from kltn.features.schema import FEATURE_GROUPS, FEATURE_SCHEMA_VERSION

SEED = 42

FEATURE_SETS: dict[str, list[str]] = {
    # mo hinh chinh: moi nhom tru selection_biased
    "main": [f for g, fs in FEATURE_GROUPS.items() if g != "selection_biased" for f in fs],
    # ablation: bo them nhom kich thuoc de kiem tra duong tat theo kich thuoc goi
    "no_size": [
        f for g, fs in FEATURE_GROUPS.items() if g not in ("selection_biased", "size") for f in fs
    ],
}
EXTRA = ["is_pypi"]  # 1 cho PyPI, 0 cho npm (mot mo hinh chung cho ca hai he sinh thai)
# nhom dac trung duoc dua vao evidence cua tung mau (ly do de nguoi doc kiem tra)
EVIDENCE_GROUPS = ("install", "behavior", "obfuscation")


@dataclass
class Dataset:
    sample_ids: list[str]
    ecosystems: np.ndarray  # "npm" / "pypi"
    splits: np.ndarray  # "train" / "val" / "test"
    clusters: np.ndarray
    X: np.ndarray
    y: np.ndarray  # 1 = malicious
    feature_names: list[str]


def load_dataset(features_csv: Path, split_csv: Path, feature_set: str = "main") -> Dataset:
    """Ghep features.csv (khong co nhan) voi file split (co nhan, cum, split)."""
    names = FEATURE_SETS[feature_set] + EXTRA
    split = {r["sample_id"]: r for r in csv.DictReader(split_csv.open(encoding="utf-8"))}
    ids, eco, spl, cl, rows, y = [], [], [], [], [], []
    for r in csv.DictReader(features_csv.open(encoding="utf-8")):
        s = split.get(r["sample_id"])
        if s is None:  # mau loi hoac bi loai: khong co trong split
            continue
        if r.get("schema_version") != FEATURE_SCHEMA_VERSION:
            raise ValueError(
                f"{r['sample_id']}: schema {r.get('schema_version')} khac {FEATURE_SCHEMA_VERSION}"
            )
        r = dict(r, is_pypi="1" if s["ecosystem"] == "pypi" else "0")
        ids.append(r["sample_id"])
        eco.append(s["ecosystem"])
        spl.append(s["split"])
        cl.append(s["cluster_id"])
        rows.append([float(r[n] or 0) for n in names])
        y.append(1 if s["label"] == "malicious" else 0)
    missing = set(split) - set(ids)
    if missing:
        raise ValueError(f"{len(missing)} mau trong split khong co dac trung, vd {min(missing)}")
    return Dataset(
        ids,
        np.array(eco),
        np.array(spl),
        np.array(cl),
        np.array(rows, dtype=float),
        np.array(y),
        names,
    )


def _log1p(x):
    return np.log1p(np.clip(x, 0, None))


DEFAULT_PARAMS: dict[str, dict] = {
    "lr": {"C": 1.0},
    "rf": {"n_estimators": 500, "min_samples_leaf": 2, "max_features": "sqrt"},
    "xgb": {"n_estimators": 400, "max_depth": 5, "learning_rate": 0.05},
}


def make_model(name: str, params: dict | None = None):
    """Tra ve (ten phuong phap, mo hinh chua fit). ``params`` ghi de DEFAULT_PARAMS; seed co dinh."""
    from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import FunctionTransformer, StandardScaler

    if name not in DEFAULT_PARAMS:
        raise ValueError(f"mo hinh khong ho tro: {name}")
    p = {**DEFAULT_PARAMS[name], **(params or {})}
    if name == "lr":
        return "ml_lr", make_pipeline(
            FunctionTransformer(_log1p),
            StandardScaler(),
            LogisticRegression(C=p["C"], class_weight="balanced", max_iter=5000, random_state=SEED),
        )
    if name == "rf":
        return "ml_rf", RandomForestClassifier(
            n_estimators=p["n_estimators"],
            min_samples_leaf=p["min_samples_leaf"],
            max_features=p["max_features"],
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=SEED,
        )
    try:
        from xgboost import XGBClassifier
    except ImportError:  # chua cai xgboost: dung gradient boosting cua scikit-learn
        return "ml_hgb", HistGradientBoostingClassifier(random_state=SEED)
    return "ml_xgb", XGBClassifier(
        n_estimators=p["n_estimators"],
        max_depth=p["max_depth"],
        learning_rate=p["learning_rate"],
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="logloss",
        n_jobs=2,
        random_state=SEED,
    )


def choose_threshold(y: np.ndarray, score: np.ndarray) -> float:
    """Nguong cho F1 cao nhat (chi goi voi du lieu validation)."""
    best_t, best_f1 = 0.5, -1.0
    for t in np.unique(score):
        f1 = metrics(y, score, t)["f1"]
        if f1 > best_f1:
            best_t, best_f1 = float(t), f1
    return best_t


def metrics(y: np.ndarray, score: np.ndarray, threshold: float) -> dict:
    from sklearn.metrics import average_precision_score, roc_auc_score

    pred = score >= threshold
    tp = int(np.sum(pred & (y == 1)))
    fp = int(np.sum(pred & (y == 0)))
    fn = int(np.sum(~pred & (y == 1)))
    tn = int(np.sum(~pred & (y == 0)))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    two_classes = len(set(y.tolist())) == 2
    return {
        "n": len(y),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": prec,
        "recall": rec,
        "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
        "fpr": fp / (fp + tn) if fp + tn else 0.0,
        "roc_auc": float(roc_auc_score(y, score)) if two_classes else None,
        "pr_auc": float(average_precision_score(y, score)) if two_classes else None,
    }


def scoped_metrics(ds: Dataset, mask: np.ndarray, score: np.ndarray, threshold: float) -> dict:
    """Chi so cho toan bo, rieng npm, rieng PyPI tren cac mau ``mask``."""
    out = {}
    for scope in ("all", "npm", "pypi"):
        m = mask if scope == "all" else mask & (ds.ecosystems == scope)
        out[scope] = metrics(ds.y[m], score[m], threshold)
    return out


def evidence(ds: Dataset, i: int, limit: int = 8) -> list[dict]:
    """Cac dac trung nguy hiem khac 0 cua mau i (lam bang chung de doc lai)."""
    keep = {f for g in EVIDENCE_GROUPS for f in FEATURE_GROUPS[g]}
    items = [
        {"feature": n, "value": float(v)}
        for n, v in zip(ds.feature_names, ds.X[i], strict=True)
        if n in keep and v
    ]
    return items[:limit]


def run(
    ds: Dataset,
    model_name: str,
    run_id: str,
    final: bool = False,
    importance: bool = True,
    params: dict | None = None,
) -> dict:
    """Fit tren train, chon nguong tren val, (tuy chon) danh gia test. Tra ve ket qua + predictions."""
    method, model = make_model(model_name, params)
    train, val, test = (ds.splits == s for s in ("train", "val", "test"))
    model.fit(ds.X[train], ds.y[train])
    score = model.predict_proba(ds.X)[:, 1]
    threshold = choose_threshold(ds.y[val], score[val])
    result = {
        "method": method,
        "run_id": run_id,
        "params": {**DEFAULT_PARAMS[model_name], **(params or {})},
        "threshold": threshold,
        "n_features": len(ds.feature_names),
        "val": scoped_metrics(ds, val, score, threshold),
        "test": scoped_metrics(ds, test, score, threshold) if final else None,
    }
    if importance:
        from sklearn.inspection import permutation_importance

        imp = permutation_importance(
            model,
            ds.X[val],
            ds.y[val],
            scoring="average_precision",
            n_repeats=5,
            random_state=SEED,
            n_jobs=1,
        )
        order = np.argsort(-imp.importances_mean)
        result["importance"] = [
            {
                "feature": ds.feature_names[k],
                "mean": float(imp.importances_mean[k]),
                "std": float(imp.importances_std[k]),
            }
            for k in order
        ]
    keep = val | test if final else val
    rule = f"score>={threshold:.6f}"
    result["predictions"] = [
        {
            "sample_id": ds.sample_ids[i],
            "method": method,
            "method_version": f"features-{FEATURE_SCHEMA_VERSION}",
            "run_id": run_id,
            "split": str(ds.splits[i]),
            "ecosystem": str(ds.ecosystems[i]),
            "status": "malicious" if score[i] >= threshold else "benign",
            "label": "malicious" if score[i] >= threshold else "benign",
            "score": float(score[i]),
            "decision_rule": rule,
            "evidence": evidence(ds, i),
        }
        for i in np.flatnonzero(keep)
    ]
    return result
