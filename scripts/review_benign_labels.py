"""Lop 5 kiem tra nhan lanh tinh: goi LANH bi ML/GuardDog bao doc + bang chung OSV/registry.

Chay tu ~/kltn-team (chi doc file ket qua; tra OSV chi gui ten + phien ban goi):
  python scripts/review_benign_labels.py \
      --ml artifacts/predictions/ml/<run>/predictions_ml_xgb.jsonl \
      [--ml .../predictions_ml_rf.jsonl] [--guarddog data/external/guarddog_6000_slim.jsonl] \
      --osv

Dau ra: data/interim/benign_review_<part>.csv (ngoai Git) de kiem tra tay. Cot
``osv_malicious = 1`` nghia la OSV co muc MAL-* cho dung phien ban: nhieu kha nang NHAN SAI.
--part all: moi tap (dung cho lop 5, lam TRUOC khi mo test; chi lap danh sach, khong tinh
chi so). Quy tac doi nhan dat truoc: chi doi khi co bang chung doc lap (OSV MAL-*, bi go
khoi registry, doc ma thay hanh vi doc), khong vi mot cong cu bao doc.
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kltn.evaluation.compare import load_guarddog, load_ml, load_truth  # noqa: E402
from kltn.evaluation.label_review import (  # noqa: E402
    flagged_benign,
    osv_lookup,
    registry_status,
)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--ml", type=Path, action="append", default=[])
    ap.add_argument("--guarddog", type=Path)
    ap.add_argument("--min-risk", default="suspicious")
    ap.add_argument("--split", type=Path, default=Path("data/manifests/split_v1.csv"))
    ap.add_argument("--part", default="val", choices=["val", "test", "all"])
    ap.add_argument("--final", action="store_true")
    ap.add_argument("--osv", action="store_true", help="Tra OSV (can Internet)")
    ap.add_argument(
        "--registry",
        action="store_true",
        help="Kiem tra phien ban con tren npm/PyPI khong (can Internet)",
    )
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    if args.part == "test" and not args.final:
        ap.error("tap test bi khoa: them --final khi moi lua chon da chot")
    if not args.ml and not args.guarddog:
        ap.error("can it nhat --ml hoac --guarddog")

    truth = load_truth(args.split, args.part)
    methods = {p.stem.replace("predictions_", ""): load_ml(p, truth) for p in args.ml}
    if args.guarddog:
        methods[f"guarddog>={args.min_risk}"] = load_guarddog(args.guarddog, truth, args.min_risk)
    rows = flagged_benign(truth, methods)
    n_benign = sum(v["label"] == "benign" for v in truth.values())
    print(
        f"Tap {args.part}: {n_benign} goi lanh; {len(rows)} goi bi it nhat 1 phuong phap "
        f"bao doc ({', '.join(methods)})"
    )
    fields = ["sample_id", "ecosystem", "name", "version", "flagged_by"]
    if args.osv and rows:
        osv_lookup(rows)
        fields += ["osv_ids", "osv_malicious"]
        mal = [r for r in rows if r["osv_malicious"]]
        print(
            f"OSV: {sum(bool(r['osv_ids']) for r in rows)} goi co muc OSV, "
            f"{len(mal)} goi co muc MAL-* (nghi nhan sai):"
        )
        for r in mal:
            print(f"  {r['sample_id']}  {r['osv_ids']}")
    if args.registry and rows:
        for r in rows:
            key = next(k for k, v in truth.items() if v["sample_id"] == r["sample_id"])
            r["split"] = truth[key]["split"]
            r["registry"] = registry_status(r)
        fields += ["registry"]
        counts = {}
        for r in rows:
            counts[r["registry"]] = counts.get(r["registry"], 0) + 1
        print("Registry:", ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
        for r in rows:
            if r["registry"] not in ("present", "unknown"):
                print(f"  {r['sample_id']}  {r['registry']}")
    for r in rows:
        r.setdefault(
            "split", next(v["split"] for v in truth.values() if v["sample_id"] == r["sample_id"])
        )
    fields.insert(1, "split")
    fields += ["review_verdict", "review_note"]  # de trong, nguoi kiem tra dien tay
    out = args.out or Path(f"data/interim/benign_review_{args.part}.csv")
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    by = {}
    for r in rows:
        by[r["flagged_by"]] = by.get(r["flagged_by"], 0) + 1
    for k, v in sorted(by.items(), key=lambda kv: -kv[1]):
        print(f"  {k}: {v}")
    print(f"Da ghi {out} (dien cot review_verdict: fp_that / nhan_sai / chua_ro)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
