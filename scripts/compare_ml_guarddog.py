"""So sanh mo hinh ML voi GuardDog tren cung tap mau (mac dinh: VALIDATION).

Chay tu ~/kltn-team (chi doc file ket qua va file split, khong dung toi ma doc):
  python scripts/compare_ml_guarddog.py \
      --ml artifacts/predictions/ml/<run>/predictions_ml_xgb.jsonl \
      --guarddog <thu muc run GuardDog hoac file .jsonl> --min-risk suspicious

--min-risk la quy tac GuardDog da chon tren validation (task 30: suspicious).
Tap test chi dung khi them --part test --final (sau khi moi lua chon da chot).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kltn.evaluation.compare import (  # noqa: E402
    evaluate,
    load_guarddog,
    load_ml,
    load_truth,
    mcnemar,
    overlap,
)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--ml", type=Path, required=True, help="predictions_<method>.jsonl cua ML")
    ap.add_argument("--guarddog", type=Path, required=True)
    ap.add_argument("--min-risk", default="suspicious")
    ap.add_argument("--split", type=Path, default=Path("data/manifests/split_v1.csv"))
    ap.add_argument("--part", default="val", choices=["val", "test"])
    ap.add_argument("--final", action="store_true", help="Bat buoc khi --part test")
    ap.add_argument("--json-out", type=Path)
    args = ap.parse_args(argv)
    if args.part == "test" and not args.final:
        ap.error("tap test bi khoa: them --final khi moi lua chon da chot")

    truth = load_truth(args.split, args.part)
    ml = load_ml(args.ml, truth)
    gd = load_guarddog(args.guarddog, truth, args.min_risk)
    ml_name = args.ml.stem.replace("predictions_", "")
    gd_name = f"guarddog (risk>={args.min_risk})"
    n_mal = sum(v["label"] == "malicious" for v in truth.values())
    print(f"Tap {args.part}: {len(truth)} mau ({n_mal} doc hai, {len(truth) - n_mal} lanh tinh)")
    print(
        f"Thieu du doan: ML {len(truth) - sum(v is not None for v in ml.values())}, "
        f"GuardDog {len(truth) - sum(v is not None for v in gd.values())} "
        "(mau doc thieu = bo sot; mau lanh thieu khong tinh FP/TN)\n"
    )

    head = "| Phuong phap | Pham vi | TP | FN | FP | TN | Precision | Recall | F1 | FPR |"
    print(head + "\n|" + "---|" * 10)
    rows = []
    for name, flags in ((ml_name, ml), (gd_name, gd)):
        for eco in (None, "npm", "pypi"):
            m = evaluate(truth, flags, eco)
            rows.append({"method": name, **m})
            print(
                f"| {name} | {m['ecosystem']} | {m['tp']} | {m['fn']} | {m['fp']} | {m['tn']} "
                f"| {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} "
                f"| {m['fpr']:.3f} |"
            )

    mal = overlap(truth, ml, gd, "malicious")
    ben = overlap(truth, ml, gd, "benign")
    test = mcnemar(truth, ml, gd)
    print(
        f"\nGoi DOC HAI bi phat hien: ca hai {mal['both']}, chi ML {mal['only_a']}, "
        f"chi GuardDog {mal['only_b']}, ca hai bo sot {mal['neither']}"
    )
    print(
        f"Goi LANH bi bao nham: ca hai {ben['both']}, chi ML {ben['only_a']}, "
        f"chi GuardDog {ben['only_b']}"
    )
    print(
        f"McNemar: ML dung/GuardDog sai {test['a_correct_b_wrong']}, "
        f"GuardDog dung/ML sai {test['b_correct_a_wrong']}, p = {test['p_value']:.2e}"
    )
    if args.json_out:
        args.json_out.write_text(
            json.dumps(
                {
                    "part": args.part,
                    "split": str(args.split),
                    "ml": ml_name,
                    "guarddog": gd_name,
                    "metrics": rows,
                    "malicious_overlap": mal,
                    "benign_overlap": ben,
                    "mcnemar": test,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        print(f"Da ghi {args.json_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
