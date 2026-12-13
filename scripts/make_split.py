"""Chia train/validation/test theo thoi gian, giu nguyen cum trung (chi doc CSV).

Chay tu ~/kltn-team sau khi co samples_index.csv, dedup_clusters.csv va exclusions.csv:
  python scripts/make_split.py                          # tu chon moc cho ti le 60/20/20
  python scripts/make_split.py --val-start 2025-03-01 --test-start 2025-09-01   # moc nhap tay
  python scripts/make_split.py --per-group              # moi nhom mot cap moc rieng

Dau ra: data/manifests/split_v0_provisional.csv (dua len Git: sample_id, nhan, ngay, cum,
split; khong co ma doc). Doi --out thanh split_v1.csv khi GVHD chot moc.
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kltn.data.split import (  # noqa: E402
    SPLITS,
    assign,
    assign_per_group,
    build_units,
    check_leakage,
    choose_cutoffs,
    choose_cutoffs_per_group,
)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--index", type=Path, default=Path("data/processed/samples_index.csv"))
    ap.add_argument("--clusters", type=Path, default=Path("data/processed/dedup_clusters.csv"))
    ap.add_argument("--exclusions", type=Path, default=Path("data/manifests/exclusions.csv"))
    ap.add_argument("--out", type=Path, default=Path("data/manifests/split_v0_provisional.csv"))
    ap.add_argument("--ratio", default="60/20/20", help="Ti le muc tieu train/val/test")
    ap.add_argument(
        "--min-units", type=int, default=20, help="So cum toi thieu moi nhom trong val va test"
    )
    ap.add_argument("--val-start", help="Moc bat dau validation (YYYY-MM-DD), nhap tay")
    ap.add_argument("--test-start", help="Moc bat dau test (YYYY-MM-DD), nhap tay")
    ap.add_argument(
        "--per-group",
        action="store_true",
        help="Tu chon cap moc rieng cho tung nhom (ecosystem x nhan)",
    )
    args = ap.parse_args(argv)

    excluded = {r["sample_id"] for r in csv.DictReader(args.exclusions.open(encoding="utf-8"))}
    samples = [
        r
        for r in csv.DictReader(args.index.open(encoding="utf-8"))
        if r["status"] == "ok" and r["sample_id"] not in excluded
    ]
    clusters = {
        r["sample_id"]: r["cluster_id"]
        for r in csv.DictReader(args.clusters.open(encoding="utf-8"))
    }
    units = build_units(samples, clusters)
    target = tuple(int(x) / 100 for x in args.ratio.split("/"))

    if args.per_group:
        per = choose_cutoffs_per_group(units, target, args.min_units)
        split_of = assign_per_group(units, {g: (v, t) for g, (v, t, _c) in per.items()})
        lines = [
            f"  {g[0]}/{g[1]:10s} validation tu {v}, test tu {t} (do lech {c:.3f})"
            for g, (v, t, c) in per.items()
        ]
        moc = "Moc rieng tung nhom (tu dong theo phan bo ngay):\n" + "\n".join(lines)
    else:
        if args.val_start and args.test_start:
            val_start, test_start, how = args.val_start, args.test_start, "nhap tay"
        else:
            val_start, test_start, cost = choose_cutoffs(units, target, args.min_units)
            how = f"tu dong theo phan bo ngay (do lech {cost:.3f})"
        split_of = assign(units, val_start, test_start)
        moc = f"Moc: validation tu {val_start}, test tu {test_start} ({how})"
    errors = check_leakage(units, split_of, excluded, per_group=args.per_group)

    cluster_of = {s: u.cluster_id for u in units for s in u.sample_ids}
    with args.out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f,
            fieldnames=["sample_id", "ecosystem", "label", "date", "cluster_id", "split"],
            lineterminator="\n",
        )
        w.writeheader()
        for r in sorted(samples, key=lambda r: (r["date"], r["sample_id"])):
            w.writerow(
                {
                    "sample_id": r["sample_id"],
                    "ecosystem": r["ecosystem"],
                    "label": r["label"],
                    "date": r["date"][:10],
                    "cluster_id": cluster_of[r["sample_id"]],
                    "split": split_of[r["sample_id"]],
                }
            )

    print(moc)
    print(f"Mau dua vao chia: {len(samples)} (da loai {len(excluded)} mau trong exclusions)")
    head = f"{'nhom':16s}" + "".join(f"{s:>16s}" for s in SPLITS)
    print("\nSo mau (ti le) va so cum theo nhom:")
    print(head)
    by = defaultdict(lambda: defaultdict(int))
    cl = defaultdict(lambda: defaultdict(set))
    for r in samples:
        g = f"{r['ecosystem']}/{r['label']}"
        by[g][split_of[r["sample_id"]]] += 1
        cl[g][split_of[r["sample_id"]]].add(cluster_of[r["sample_id"]])
    for g in sorted(by):
        n = sum(by[g].values())
        cells = "".join(f"{by[g][s]:>6d} ({100 * by[g][s] / n:4.1f}%)" for s in SPLITS)
        print(f"{g:16s}{cells}")
        print(f"{'  so cum':16s}" + "".join(f"{len(cl[g][s]):>16d}" for s in SPLITS))
    print("\nKiem tra ro ri: " + ("OK, khong co loi" if not errors else f"{len(errors)} LOI"))
    for e in errors[:20]:
        print("  " + e)
    print(f"Da ghi {args.out}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
