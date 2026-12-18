"""Chon nguong sang loc ML cho pipeline ML -> LLM (task 48).

Goi co diem ML >= nguong duoc gui sang LLM; goi duoi nguong coi la lanh (goi doc duoi nguong
= BO SOT ngay o buoc sang loc). Quy tac dat TRUOC khi xem ket qua, chi dung validation:
- nguong = gia tri LON NHAT sao cho buoc sang loc giu lai >= ``target`` goi doc (tinh chung
  npm + PyPI); nguong lon hon -> it goi phai gui LLM hon -> re hon;
- bao cao kem duong cong o nhieu muc recall, so goi doc bi bo sot theo npm/PyPI va ti le goi
  phai gui LLM (chi phi).
"""

from __future__ import annotations

import numpy as np

TARGETS = (0.95, 0.98, 0.99, 1.0)


def screening_stats(y: np.ndarray, score: np.ndarray, eco: np.ndarray, t: float) -> dict:
    """So lieu cua buoc sang loc tai nguong ``t`` (``score >= t`` -> gui LLM)."""
    routed = score >= t
    mal = y == 1
    out = {
        "threshold": float(t),
        "n": len(y),
        "routed": int(routed.sum()),
        "routed_frac": float(routed.mean()) if len(y) else 0.0,
        "mal_total": int(mal.sum()),
        "mal_routed": int((routed & mal).sum()),
        "mal_missed": int((~routed & mal).sum()),
        "benign_routed": int((routed & ~mal).sum()),
        "benign_total": int((~mal).sum()),
    }
    out["recall"] = out["mal_routed"] / out["mal_total"] if out["mal_total"] else 0.0
    out["benign_routed_frac"] = (
        out["benign_routed"] / out["benign_total"] if out["benign_total"] else 0.0
    )
    for e in ("npm", "pypi"):
        m = mal & (eco == e)
        out[f"mal_missed_{e}"] = int((m & ~routed).sum())
        out[f"recall_{e}"] = float((m & routed).sum() / m.sum()) if m.sum() else 0.0
    return out


def choose_threshold(y: np.ndarray, score: np.ndarray, target: float) -> float:
    """Nguong lon nhat ma recall (ti le goi doc duoc gui LLM) >= ``target``.

    Ung vien la cac diem cua goi doc; ``score >= t`` nen chon diem cua goi doc o vi tri
    ``k = ceil(target * so goi doc)`` khi sap xep giam dan.
    """
    mal = np.sort(score[y == 1])[::-1]
    if len(mal) == 0:
        raise ValueError("validation khong co goi doc")
    k = int(np.ceil(target * len(mal) - 1e-9))
    k = min(max(k, 1), len(mal))
    return float(mal[k - 1])


def curve(y: np.ndarray, score: np.ndarray, eco: np.ndarray, targets=TARGETS) -> list[dict]:
    """Bang so lieu sang loc tai cac muc recall muc tieu."""
    rows = []
    for tg in targets:
        t = choose_threshold(y, score, tg)
        rows.append({"target_recall": tg, **screening_stats(y, score, eco, t)})
    return rows
