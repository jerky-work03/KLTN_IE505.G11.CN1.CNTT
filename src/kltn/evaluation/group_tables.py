"""Bang tong hop cho cac task nhom T50-T53 (dung chung cho validation va test).

- T50/T52: chi so tung phuong phap (GuardDog, ML, LLM, pipeline), chung va rieng npm/PyPI.
- T51: buoc sang loc ML gui bao nhieu goi sang LLM, giam bao nhieu lan goi; uoc luong lai theo
  ti le goi doc thuc te (du lieu cua nhom can bang ~50% goi doc, registry that thi khong).
- T53: recall theo loai tan cong (malicious_intent / compromised_lib) tung he sinh thai.
Moi quy tac (nguong ML, quy tac GuardDog, nguong sang loc) lay tu validation; module chi ap dung.
"""

from __future__ import annotations

from collections.abc import Mapping

import numpy as np

from kltn.evaluation.compare import evaluate

Flags = Mapping[str, bool | None]
PREVALENCES = (0.5, 0.01, 0.001)


def ml_flags(scores: Mapping[str, float], threshold: float) -> dict[str, bool]:
    return {k: s >= threshold for k, s in scores.items()}


def f1_threshold(truth: Mapping[str, Mapping], scores: Mapping[str, float]) -> float:
    """Nguong F1 cao nhat cho ML dung mot minh (goi voi diem validation)."""
    from kltn.baselines.ml import choose_threshold

    keys = [k for k in truth if k in scores]
    y = np.array([truth[k]["label"] == "malicious" for k in keys], dtype=int)
    return choose_threshold(y, np.array([scores[k] for k in keys]))


def method_table(truth: Mapping[str, Mapping], methods: Mapping[str, Flags]) -> list[dict]:
    """T50/T52: mot dong cho moi (phuong phap, pham vi)."""
    rows = []
    for name, flags in methods.items():
        for eco in (None, "npm", "pypi"):
            rows.append({"method": name, **evaluate(truth, flags, eco)})
    return rows


def routing_table(
    truth: Mapping[str, Mapping],
    scores: Mapping[str, float],
    threshold: float,
    prevalences=PREVALENCES,
) -> list[dict]:
    """T51: ti le goi gui LLM o du lieu cua nhom va uoc luong o cac ti le goi doc khac.

    Goi khong co diem ML duoc gui LLM (quy tac ml_failure = route_to_llm).
    """
    rows = []
    for eco in (None, "npm", "pypi"):
        keys = [k for k, v in truth.items() if eco is None or v["ecosystem"] == eco]
        mal = [k for k in keys if truth[k]["label"] == "malicious"]
        ben = [k for k in keys if truth[k]["label"] != "malicious"]

        def routed(ks):
            return sum(k not in scores or scores[k] >= threshold for k in ks)

        r_mal = routed(mal) / len(mal) if mal else 0.0
        r_ben = routed(ben) / len(ben) if ben else 0.0
        row = {
            "scope": eco or "all",
            "n": len(keys),
            "routed": routed(keys),
            "routed_frac": routed(keys) / len(keys) if keys else 0.0,
            "mal_kept": routed(mal),
            "mal_total": len(mal),
            "mal_kept_frac": r_mal,
            "benign_routed": routed(ben),
            "benign_total": len(ben),
            "benign_routed_frac": r_ben,
        }
        row["llm_call_reduction"] = 1 - row["routed_frac"]
        for p in prevalences:
            row[f"reduction_at_{p:g}"] = 1 - (p * r_mal + (1 - p) * r_ben)
        rows.append(row)
    return rows


def category_table(
    truth: Mapping[str, Mapping], categories: Mapping[str, str], methods: Mapping[str, Flags]
) -> list[dict]:
    """T53: so goi doc bi bat theo (he sinh thai, loai tan cong) cho tung phuong phap."""
    groups: dict[tuple[str, str], list[str]] = {}
    for k, v in truth.items():
        if v["label"] == "malicious":
            groups.setdefault((v["ecosystem"], categories.get(k) or "unknown"), []).append(k)
    rows = []
    for (eco, cat), keys in sorted(groups.items()):
        for name, flags in methods.items():
            caught = sum(flags.get(k) is True for k in keys)
            rows.append(
                {
                    "ecosystem": eco,
                    "category": cat,
                    "method": name,
                    "n": len(keys),
                    "caught": caught,
                    "recall": caught / len(keys),
                }
            )
    return rows
