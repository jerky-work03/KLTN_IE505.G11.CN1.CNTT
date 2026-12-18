"""Task 54: phan tich cac truong hop phan loai sai cua buoc sang loc ML tren VALIDATION.

Chay tu ~/kltn-team (chi doc file CSV/JSONL da trich; KHONG mo archive, KHONG chay ma):
  python scripts/error_analysis.py                       # tong hop + danh sach ca sai
  python scripts/error_analysis.py --show <sample_id>    # xem dac trung + bang chung 1 mau

Ca sai cua buoc sang loc (nguong T48, results/screening_threshold.json):
  bo_sot   = goi doc co diem < nguong (bi loai truoc khi toi LLM)
  bao_nham = goi lanh co diem >= nguong (ton mot lan goi LLM)
Dau ra: results/tables/error_analysis_val.csv (ten goi + so lieu, khong co ma nguon).
"""

from __future__ import annotations

import argparse
import csv
import glob
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kltn.evaluation.compare import load_guarddog, load_truth
from kltn.features.schema import FEATURE_GROUPS

BEHAVIOR = [f for g in ("install", "behavior", "obfuscation") for f in FEATURE_GROUPS[g]]


def latest(pattern: str) -> Path | None:
    files = sorted(glob.glob(pattern))
    return Path(files[-1]) if files else None


def read_csv(path: Path) -> dict[str, dict]:
    with path.open(encoding="utf-8", newline="") as f:
        return {r["sample_id"]: r for r in csv.DictReader(f)}


def show(sample_id: str, features: dict, evidence_path: Path, limit: int) -> None:
    feat = features.get(sample_id)
    if feat is None:
        raise SystemExit(f"khong thay {sample_id} trong features.csv")
    nz = {k: v for k, v in feat.items() if k in BEHAVIOR and v not in ("0", "0.0", "")}
    print(f"== {sample_id}")
    print("Kich thuoc:", {k: feat[k] for k in ("n_files", "total_bytes", "code_bytes")})
    print("Dac trung hanh vi khac 0:", nz or "KHONG CO")
    with evidence_path.open(encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("sample_id") != sample_id:
                continue
            for e in r.get("evidence", [])[:limit]:
                print(f"  [{e['feature']}] {e['path']}:{e['line']}  {e['snippet']}")
            break


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--scores", type=Path, help="val_scores.csv cua T48 (mac dinh: ban moi nhat)")
    ap.add_argument("--decision", type=Path, default=Path("results/screening_threshold.json"))
    ap.add_argument("--split", type=Path, default=Path("data/manifests/split_v1.csv"))
    ap.add_argument("--features", type=Path, default=Path("data/processed/features.csv"))
    ap.add_argument("--index", type=Path, default=Path("data/processed/samples_index.csv"))
    ap.add_argument("--evidence", type=Path, default=Path("data/processed/features_evidence.jsonl"))
    ap.add_argument("--guarddog", type=Path, default=Path("data/external/guarddog_val_slim.jsonl"))
    ap.add_argument("--out", type=Path, default=Path("results/tables/error_analysis_val.csv"))
    ap.add_argument("--show", help="sample_id can xem chi tiet")
    ap.add_argument("--limit", type=int, default=15, help="so dong bang chung toi da khi --show")
    args = ap.parse_args(argv)

    features = read_csv(args.features)
    if args.show:
        show(args.show, features, args.evidence, args.limit)
        return 0

    scores_path = args.scores or latest("artifacts/screening/*/val_scores.csv")
    if scores_path is None:
        raise SystemExit("chua co val_scores.csv: chay scripts/select_screening_threshold.py")
    t = json.loads(args.decision.read_text(encoding="utf-8"))["threshold"]
    scores = read_csv(scores_path)
    index = read_csv(args.index)
    truth = load_truth(args.split, "val")
    split = {v["sample_id"]: v for v in truth.values()}
    cluster_size = Counter(v["cluster_id"] for v in truth.values())
    gd = {}
    if args.guarddog.exists():
        flags = load_guarddog(args.guarddog, truth, "suspicious")
        gd = {truth[k]["sample_id"]: flags.get(k) for k in truth}

    rows = []
    for sid, s in scores.items():
        score = float(s["score"])
        mal = s["label"] == "malicious"
        kind = "bo_sot" if mal and score < t else "bao_nham" if not mal and score >= t else ""
        if not kind:
            continue
        feat = features[sid]
        nz = [k for k in BEHAVIOR if feat.get(k) not in ("0", "0.0", "", None)]
        g = gd.get(sid)
        rows.append(
            {
                "loai_sai": kind,
                "sample_id": sid,
                "ecosystem": s["ecosystem"],
                "category": index.get(sid, {}).get("category", ""),
                "date": index.get(sid, {}).get("date", ""),
                "cluster_size_val": cluster_size[split[sid]["cluster_id"]] if sid in split else "",
                "score": f"{score:.4f}",
                "guarddog": "" if not gd else ("bat" if g else "loi" if g is None else "khong bat"),
                "n_files": feat["n_files"],
                "total_bytes": feat["total_bytes"],
                "n_behavior_nonzero": len(nz),
                "behavior_nonzero": " ".join(nz),
            }
        )
    rows.sort(key=lambda r: (r["loai_sai"], float(r["score"])))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f, fieldnames=list(rows[0]) if rows else ["loai_sai"], lineterminator="\n"
        )
        w.writeheader()
        w.writerows(rows)

    fn = [r for r in rows if r["loai_sai"] == "bo_sot"]
    fp = [r for r in rows if r["loai_sai"] == "bao_nham"]
    print(f"Nguong {t} ({scores_path}): bo sot {len(fn)} goi doc, bao nham {len(fp)} goi lanh")
    print("\nGOI DOC BI BO SOT o buoc sang loc:")
    print("  theo he sinh thai:", dict(Counter(r["ecosystem"] for r in fn)))
    print("  theo loai tan cong:", dict(Counter(r["category"] for r in fn)))
    print(
        "  khong co dac trung hanh vi nao (khong co tin hieu tinh):",
        sum(r["n_behavior_nonzero"] == 0 for r in fn),
    )
    if gd:
        print("  GuardDog (risk>=suspicious):", dict(Counter(r["guarddog"] for r in fn)))
    for r in fn:
        print(
            f"  {r['score']}  {r['sample_id']}  [{r['category']}] cum={r['cluster_size_val']} "
            f"files={r['n_files']} hanh_vi={r['behavior_nonzero'] or '-'} gd={r['guarddog']}"
        )
    print("\nGOI LANH BI GUI LLM (bao nham), 10 diem cao nhat:")
    print("  theo he sinh thai:", dict(Counter(r["ecosystem"] for r in fp)))
    for r in sorted(fp, key=lambda r: -float(r["score"]))[:10]:
        print(
            f"  {r['score']}  {r['sample_id']}  files={r['n_files']} "
            f"hanh_vi={r['behavior_nonzero'] or '-'} gd={r['guarddog']}"
        )
    print(f"\nDa ghi {args.out}. Xem chi tiet 1 mau: --show <sample_id>")
    return 0


if __name__ == "__main__":
    sys.exit(main())
