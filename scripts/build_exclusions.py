"""Sinh danh sach mau bi loai truoc khi chia tap, theo quy tac ro rang (khong sua tay).

  python scripts/build_exclusions.py

Doc data/processed/samples_index.csv va data/processed/dedup_clusters.csv, ghi
data/manifests/exclusions.csv (dua len Git: chi co sample_id va ly do, khong co ma doc).

Quy tac:
  - empty_archive / archive_error / missing_archive / timeout: khong trich duoc dac trung
  - benign_in_malicious_cluster: goi lanh tinh nam chung cum gan trung voi goi doc hai
    (nghi gan nhan nham: cung chien dich nhung chua co trong Datadog/OSV)
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections import defaultdict
from pathlib import Path


def build_exclusions(index_rows: list[dict], cluster_rows: list[dict]) -> list[dict]:
    out = []
    for r in index_rows:
        if r["status"] != "ok":
            out.append({"sample_id": r["sample_id"], "ecosystem": r["ecosystem"],
                        "label": r["label"], "reason": r["status"], "evidence": ""})
    members: dict[str, list[dict]] = defaultdict(list)
    for r in cluster_rows:
        members[r["cluster_id"]].append(r)
    for cid, rows in sorted(members.items()):
        n_mal = sum(1 for r in rows if r["label"] == "malicious")
        if not n_mal:
            continue
        for r in rows:
            if r["label"] == "benign":
                out.append({"sample_id": r["sample_id"], "ecosystem": r["ecosystem"],
                            "label": r["label"], "reason": "benign_in_malicious_cluster",
                            "evidence": f"{cid}: gan trung voi {n_mal} mau doc hai"})
    return sorted(out, key=lambda r: (r["reason"], r["sample_id"]))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--index", type=Path, default=Path("data/processed/samples_index.csv"))
    ap.add_argument("--clusters", type=Path, default=Path("data/processed/dedup_clusters.csv"))
    ap.add_argument("--out", type=Path, default=Path("data/manifests/exclusions.csv"))
    args = ap.parse_args(argv)
    index_rows = list(csv.DictReader(args.index.open(encoding="utf-8")))
    cluster_rows = list(csv.DictReader(args.clusters.open(encoding="utf-8")))
    rows = build_exclusions(index_rows, cluster_rows)
    with args.out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["sample_id", "ecosystem", "label", "reason", "evidence"],
                           lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    by_reason: dict[str, int] = defaultdict(int)
    for r in rows:
        by_reason[r["reason"]] += 1
    print(f"Tong so mau bi loai: {len(rows)} {dict(by_reason)}")
    for r in rows:
        print(f"  {r['reason']:28s} {r['sample_id']}  {r['evidence']}")
    print(f"Da ghi {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
