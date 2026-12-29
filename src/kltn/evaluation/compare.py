"""So sanh hai phuong phap (ML va GuardDog) tren cung mot tap mau.

Quy uoc dem (giong scripts/guarddog/select_threshold.py cua nhom):
- Nhan that lay tu file split, khong lay tu ket qua phuong phap.
- Mau doc hai bi loi quet / khong co du doan -> tinh la BO SOT (FN).
- Mau lanh tinh bi loi -> khong tinh vao FP/TN, chi bao cao rieng (do phu).
- Chi doc cac dong cua split duoc yeu cau (mac dinh ``val``); test chi khi goi ro.
Khong doc evidence (co the chua ma doc).
"""

from __future__ import annotations

import csv
import glob
import json
import math
import re
from pathlib import Path

RISK_ORDER = ("no_risks_detected", "low", "suspicious", "high_risk")


def match_key(sample_id: str) -> str:
    """Khoa noi hai cach viet sample_id (cung quy tac voi select_threshold.py).

    File split ghi npm scoped la ``@scope@name`` va viet thuong ten PyPI; ket qua GuardDog
    ghi ``@scope/name`` va giu nguyen ten PyPI. Khoa tra lai dau ``/`` cho npm va chuan hoa
    ten PyPI theo PEP 503.
    """
    ecosystem, rest = sample_id.split(":", 1)
    name, version = rest.rsplit("@", 1)
    if ecosystem == "npm" and name.startswith("@") and "/" not in name and "@" in name[1:]:
        scope, bare = name[1:].split("@", 1)
        name = f"@{scope}/{bare}"
    elif ecosystem == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    return f"{ecosystem}:{name}@{version}"


def load_truth(split_csv: Path, part: str = "val") -> dict[str, dict]:
    """``khoa -> {sample_id, ecosystem, label, cluster_id, split}`` cho cac dong thuoc ``part``
    (``"all"`` = moi tap; chi dung cho kiem tra nhan, khong de tinh chi so)."""
    out: dict[str, dict] = {}
    with split_csv.open(encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if part != "all" and r["split"] != part:
                continue
            key = match_key(r["sample_id"])
            if key in out:
                raise ValueError(f"trung khoa trong split: {r['sample_id']}")
            out[key] = {
                "sample_id": r["sample_id"],
                "ecosystem": r["ecosystem"],
                "label": r["label"],
                "cluster_id": r.get("cluster_id", ""),
                "split": r["split"],
            }
    if not out:
        raise ValueError(f"split {split_csv} khong co dong nao thuoc {part!r}")
    return out


def _read_jsonl(paths: list[str]):
    for name in paths:
        with open(name, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    yield json.loads(line)


def load_ml(path: Path, truth: dict[str, dict]) -> dict[str, bool | None]:
    """Du doan ML (predictions_<method>.jsonl): ``khoa -> True/False`` (None neu loi)."""
    out: dict[str, bool | None] = {}
    for r in _read_jsonl([str(path)]):
        key = match_key(r["sample_id"])
        if key in truth:
            out[key] = {"malicious": True, "benign": False}.get(r.get("status"))
    return out


def load_exclusions(path: Path, split_csv: Path) -> dict[str, str]:
    """``khoa -> ly do`` cua goi lanh tinh bi loai vi sai nhan (docs/benign-label-audit.md, quy tac 2).

    Dung khi file co goi la, goi khong phai lanh tinh, goi lap hoac thieu ly do: mot dong go sai se
    lam chi so khac di ma khong ai biet.
    """
    known, out = load_truth(split_csv, "all"), {}
    with path.open(encoding="utf-8-sig", newline="") as f:
        for r in csv.DictReader(f):
            key, reason = match_key(r["sample_id"]), (r["reason"] or "").strip()
            if key not in known or known[key]["label"] != "benign":
                raise ValueError(f"{r['sample_id']} khong phai goi lanh tinh trong {split_csv.name}")
            if key in out or not reason:
                raise ValueError(f"{r['sample_id']}: bi lap hoac thieu ly do")
            out[key] = reason
    return out


def load_guarddog(path: Path, truth: dict[str, dict], min_risk: str) -> dict[str, bool | None]:
    """Ket qua GuardDog: thu muc run (batches/*/predictions.jsonl) hoac mot file jsonl.

    ``True`` khi risk_label >= ``min_risk``; ``None`` khi quet loi hoac nhan rui ro la.
    """
    if min_risk not in RISK_ORDER[1:]:
        raise ValueError(f"min_risk phai la mot trong {RISK_ORDER[1:]}")
    files = (
        sorted(glob.glob(str(path / "batches" / "batch-*" / "predictions.jsonl")))
        if path.is_dir()
        else [str(path)]
    )
    if not files:
        raise FileNotFoundError(f"khong thay predictions.jsonl trong {path}")
    cut = RISK_ORDER.index(min_risk)
    out: dict[str, bool | None] = {}
    for r in _read_jsonl(files):
        key = match_key(r["sample_id"])
        if key not in truth:
            continue
        if r.get("ecosystem") and r["ecosystem"] != truth[key]["ecosystem"]:
            raise ValueError(f"lech he sinh thai: {r['sample_id']}")
        ok = r.get("scanner_status", "completed") == "completed" and r.get("status") != "error"
        label = r.get("risk_label")
        out[key] = RISK_ORDER.index(label) >= cut if ok and label in RISK_ORDER else None
    return out


def evaluate(
    truth: dict[str, dict], flags: dict[str, bool | None], ecosystem: str | None = None
) -> dict:
    tp = fn = fp = tn = benign_missing = 0
    for key, info in truth.items():
        if ecosystem and info["ecosystem"] != ecosystem:
            continue
        flag = flags.get(key)
        if info["label"] == "malicious":
            tp += flag is True
            fn += flag is not True
        elif flag is None:
            benign_missing += 1
        else:
            fp += flag
            tn += not flag
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {
        "ecosystem": ecosystem or "all",
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "benign_missing": benign_missing,
        "precision": prec,
        "recall": rec,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0,
        "fpr": fp / (fp + tn) if fp + tn else 0.0,
    }


def overlap(
    truth: dict[str, dict], a: dict[str, bool | None], b: dict[str, bool | None], label: str
) -> dict[str, int]:
    """Dem mau ``label`` bi gan co doc boi ca hai / chi a / chi b / khong ai."""
    out = {"both": 0, "only_a": 0, "only_b": 0, "neither": 0}
    for key, info in truth.items():
        if info["label"] != label:
            continue
        fa, fb = a.get(key) is True, b.get(key) is True
        out["both" if fa and fb else "only_a" if fa else "only_b" if fb else "neither"] += 1
    return out


def mcnemar(truth: dict[str, dict], a: dict[str, bool | None], b: dict[str, bool | None]) -> dict:
    """Kiem dinh McNemar chinh xac (nhi thuc, hai phia) tren cac mau hai ben deu co du doan.

    b01 = a dung, b sai; b10 = a sai, b dung. p nho (< 0,05) -> khac biet co y nghia.
    """
    a_only = b_only = 0
    for key, info in truth.items():
        if a.get(key) is None or b.get(key) is None:
            continue
        mal = info["label"] == "malicious"
        ca, cb = a[key] == mal, b[key] == mal
        a_only += ca and not cb
        b_only += cb and not ca
    n, k = a_only + b_only, min(a_only, b_only)
    p = min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2**n) if n else 1.0
    return {"a_correct_b_wrong": a_only, "b_correct_a_wrong": b_only, "p_value": p}
