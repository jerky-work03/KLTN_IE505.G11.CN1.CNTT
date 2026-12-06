"""Tim goi trung va gan trung noi dung ma nguon (chi doc archive, khong giai nen, khong chay).

Chay tu ~/kltn-team, sau khi da co data/processed/samples_index.csv (tu extract_features.py):
  python scripts/deduplicate.py

Dau ra (trong data/processed, nam ngoai Git):
  dedup_clusters.csv  moi mau 1 dong: cluster_id, kich thuoc cum, nhom trung tuyet doi,
                      cum co lan nhan hay khong, mau dai dien cua cum
In tong ket: so mau, so noi dung khac nhau, so cum, cac cum lon nhat, cum lan nhan.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kltn.data.archive import read_archive  # noqa: E402
from kltn.data.deduplicate import NEAR_THRESHOLD, fingerprint, group  # noqa: E402


def work(row: dict):
    content = read_archive(row["archive"])
    return fingerprint(row["sample_id"], row["ecosystem"], content, row["package"], row["version"])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--index", type=Path, default=Path("data/processed/samples_index.csv"))
    ap.add_argument("--out", type=Path, default=Path("data/processed/dedup_clusters.csv"))
    ap.add_argument("--threshold", type=float, default=NEAR_THRESHOLD,
                    help="Nguong Jaccard de coi la gan trung (mac dinh 0,8)")
    ap.add_argument("--workers", type=int, default=2)
    args = ap.parse_args(argv)

    rows = [r for r in csv.DictReader(args.index.open(encoding="utf-8")) if r["status"] == "ok"]
    meta = {r["sample_id"]: r for r in rows}
    print(f"So mau (status ok): {len(rows)}")
    start, fps = time.time(), []
    with concurrent.futures.ProcessPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(work, r) for r in rows]
        for i, fut in enumerate(concurrent.futures.as_completed(futures), 1):
            fps.append(fut.result())
            if i % 500 == 0:
                print(f"  da doc {i}/{len(rows)} ({time.time() - start:.0f}s)", flush=True)

    clusters, stats = group(fps, threshold=args.threshold)
    by_cluster: dict[str, list[str]] = defaultdict(list)
    for sid, c in clusters.items():
        by_cluster[c["cluster_id"]].append(sid)
    mixed = {cid for cid, ids in by_cluster.items() if len({meta[s]["label"] for s in ids}) > 1}
    # dai dien: mau co ngay som nhat trong cum (giu neu chon cach "moi cum 1 mau")
    rep = {cid: min(ids, key=lambda s: (meta[s]["date"], s)) for cid, ids in by_cluster.items()}

    fields = ["sample_id", "ecosystem", "label", "date", "cluster_id", "cluster_size",
              "exact_group", "mixed_label", "is_representative", "n_shingles"]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        for r in rows:
            c = clusters[r["sample_id"]]
            w.writerow({"sample_id": r["sample_id"], "ecosystem": r["ecosystem"],
                        "label": r["label"], "date": r["date"], "cluster_id": c["cluster_id"],
                        "cluster_size": c["cluster_size"], "exact_group": c["exact_group"],
                        "mixed_label": int(c["cluster_id"] in mixed),
                        "is_representative": int(rep[c["cluster_id"]] == r["sample_id"]),
                        "n_shingles": c["n_shingles"]})

    print("\n=== Tong ket ===")
    print(f"Thoi gian: {time.time() - start:.0f}s; nguong gan trung: {args.threshold}")
    print(f"{'nhom':16s} {'so mau':>7s} {'noi dung khac':>14s} {'so cum':>7s} {'mau trong cum >1':>17s}")
    for eco in ["npm", "pypi"]:
        for lab in ["malicious", "benign"]:
            ids = [s for s, m in meta.items() if m["ecosystem"] == eco and m["label"] == lab]
            exact = {clusters[s]["exact_group"] for s in ids}
            cl = {clusters[s]["cluster_id"] for s in ids}
            dup = sum(1 for s in ids if clusters[s]["cluster_size"] > 1)
            print(f"{eco + '/' + lab:16s} {len(ids):7d} {len(exact):14d} {len(cl):7d} {dup:17d}")
    print(f"Cap gan trung tim duoc: {stats['near_pairs']}")
    print(f"Cum lan nhan (co ca doc hai va lanh tinh): {len(mixed)}")
    print("10 cum lon nhat:")
    for cid, ids in sorted(by_cluster.items(), key=lambda x: -len(x[1]))[:10]:
        labs = Counter(meta[s]["label"] for s in ids)
        ex = sorted(meta[s]["package"] for s in ids)[:3]
        print(f"  {cid}: {len(ids)} mau {dict(labs)} vi du {ex}")
    print(f"Da ghi {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
