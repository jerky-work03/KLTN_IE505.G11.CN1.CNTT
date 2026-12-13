"""Time-aware train/validation/test split.

Nguyen tac:
- Chia theo thoi gian: train < validation < test (ngay phat hien voi goi doc hai, ngay phat
  hanh voi goi lanh tinh).
- Giu nguyen cum trung/gan trung (dedup_clusters.csv): ca cum di theo NGAY SOM NHAT cua cum,
  nen mot chien dich khong the nam o ca train lan test.
- Loai cac mau trong exclusions.csv truoc khi chia.
- Mac dinh hai moc ngay dung chung cho moi nhom (npm/PyPI x doc hai/lanh tinh). Che do
  ``per_group``: moi nhom co cap moc rieng (dung khi phan bo ngay giua cac nhom qua khac
  nhau, vd PyPI doc hai tap trung 2023-2024). Thu tu thoi gian khi do chi dam bao trong
  tung nhom. Moc chon tu dong chi dua tren phan bo ngay (muc tieu mac dinh 60/20/20),
  khong dung ket qua mo hinh nao.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

SPLITS = ("train", "val", "test")


@dataclass(frozen=True)
class Unit:
    """Mot cum (hoac mot mau don le) duoc chia nhu mot khoi."""

    cluster_id: str
    group: tuple[str, str]  # (ecosystem, label) chiem da so trong cum
    start: str  # ngay som nhat trong cum, dang YYYY-MM-DD
    sample_ids: tuple[str, ...]


def build_units(samples: list[dict], clusters: dict[str, str]) -> list[Unit]:
    """Gom mau theo cum. ``samples`` co sample_id, ecosystem, label, date."""
    members: dict[str, list[dict]] = defaultdict(list)
    for s in samples:
        members[clusters.get(s["sample_id"], "single:" + s["sample_id"])].append(s)
    units = []
    for cid, rows in members.items():
        counts: dict[tuple[str, str], int] = defaultdict(int)
        for r in rows:
            counts[(r["ecosystem"], r["label"])] += 1
        group = max(counts, key=lambda g: (counts[g], g))
        units.append(
            Unit(
                cid,
                group,
                min(r["date"][:10] for r in rows),
                tuple(sorted(r["sample_id"] for r in rows)),
            )
        )
    return sorted(units, key=lambda u: (u.start, u.cluster_id))


def assign(units: list[Unit], val_start: str, test_start: str) -> dict[str, str]:
    """Gan split cho tung mau: start < val_start -> train; < test_start -> val; con lai test."""
    if not val_start < test_start:
        raise ValueError("val_start phai nho hon test_start")
    out = {}
    for u in units:
        split = "train" if u.start < val_start else "val" if u.start < test_start else "test"
        for s in u.sample_ids:
            out[s] = split
    return out


def assign_per_group(
    units: list[Unit], cutoffs: dict[tuple[str, str], tuple[str, str]]
) -> dict[str, str]:
    """Nhu ``assign`` nhung moi nhom (ecosystem, label) dung cap moc rieng."""
    out = {}
    for g, (v, t) in cutoffs.items():
        out.update(assign([u for u in units if u.group == g], v, t))
    return out


def choose_cutoffs_per_group(
    units: list[Unit], target: tuple[float, float, float] = (0.6, 0.2, 0.2), min_units: int = 20
) -> dict[tuple[str, str], tuple[str, str, float]]:
    """Chon cap moc rieng cho tung nhom; tra ve {nhom: (val_start, test_start, do lech)}."""
    return {
        g: choose_cutoffs([u for u in units if u.group == g], target, min_units)
        for g in sorted({u.group for u in units})
    }


def fractions(units: list[Unit], split_of: dict[str, str]) -> dict[tuple[str, str], dict]:
    """Ti le mau moi split theo tung nhom (ecosystem, label) cua tung mau."""
    return _fractions_from_counts(_counts(units, split_of))


def _counts(units, split_of):
    c: dict[tuple[str, str], dict[str, int]] = defaultdict(lambda: dict.fromkeys(SPLITS, 0))
    for u in units:
        for s in u.sample_ids:
            c[u.group][split_of[s]] += 1
    return c


def _fractions_from_counts(c):
    out = {}
    for g, d in c.items():
        n = sum(d.values()) or 1
        out[g] = {k: d[k] / n for k in SPLITS} | {"n": sum(d.values())}
    return out


def choose_cutoffs(
    units: list[Unit], target: tuple[float, float, float] = (0.6, 0.2, 0.2), min_units: int = 20
) -> tuple[str, str, float]:
    """Tim (val_start, test_start) de ti le moi nhom gan ``target`` nhat.

    Ung vien la cac ngay bat dau cum. Muc tieu: tong do lech tuyet doi cua ti le train,
    val, test tren moi nhom. Rang buoc: moi nhom co it nhat ``min_units`` cum o val va test.
    Tra ve (val_start, test_start, do lech).
    """
    dates = sorted({u.start for u in units})
    groups = sorted({u.group for u in units})
    per_group = {g: [u for u in units if u.group == g] for g in groups}
    total = {g: sum(len(u.sample_ids) for u in per_group[g]) for g in groups}
    # dem tich luy (so mau, so cum) co ngay bat dau < moi ngay ung vien, cho tung nhom
    cache = {}
    for g in groups:
        us = sorted(per_group[g], key=lambda u: u.start)
        i = n = k = 0
        for d in dates:
            while i < len(us) and us[i].start < d:
                n += len(us[i].sample_ids)
                k += 1
                i += 1
            cache[(g, d)] = (n, k)
    best = None
    for i, v in enumerate(dates):
        for t in dates[i + 1 :]:
            cost, ok = 0.0, True
            for g in groups:
                nv, kv = cache[(g, v)]
                nt, kt = cache[(g, t)]
                n, k_all = total[g], len(per_group[g])
                if kt - kv < min_units or k_all - kt < min_units:
                    ok = False
                    break
                fr = (nv / n, (nt - nv) / n, (n - nt) / n)
                cost += sum(abs(a - b) for a, b in zip(fr, target, strict=True))
            if ok and (best is None or cost < best[2]):
                best = (v, t, cost)
    if best is None:
        raise ValueError("Khong tim duoc moc thoa man so cum toi thieu; giam min_units")
    return best


def check_leakage(
    units: list[Unit], split_of: dict[str, str], excluded: set[str], per_group: bool = False
) -> list[str]:
    """Tra ve danh sach loi (rong = khong ro ri).

    ``per_group``: kiem tra thu tu thoi gian train < val < test trong tung nhom thay vi toan bo.
    """
    errors = []
    for u in units:
        sp = {split_of[s] for s in u.sample_ids}
        if len(sp) > 1:
            errors.append(f"cum {u.cluster_id} nam o nhieu split: {sorted(sp)}")
    for s in excluded:
        if s in split_of:
            errors.append(f"mau bi loai van duoc chia: {s}")
    scopes = (
        [[u for u in units if u.group == g] for g in sorted({u.group for u in units})]
        if per_group
        else [units]
    )
    for us in scopes:
        name = f" ({us[0].group[0]}/{us[0].group[1]})" if per_group and us else ""
        last = {k: "" for k in SPLITS}
        first = {k: "9999" for k in SPLITS}
        for u in us:
            sp = split_of[u.sample_ids[0]]
            last[sp] = max(last[sp], u.start)
            first[sp] = min(first[sp], u.start)
        if last["train"] and first["val"] != "9999" and not last["train"] < first["val"]:
            errors.append(f"train khong dung truoc val theo thoi gian{name}")
        if last["val"] and first["test"] != "9999" and not last["val"] < first["test"]:
            errors.append(f"val khong dung truoc test theo thoi gian{name}")
    return errors
