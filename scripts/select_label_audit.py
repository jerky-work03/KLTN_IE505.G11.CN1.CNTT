"""Chon 120 goi lanh tinh de hai nguoi kiem tra nhan bang tay (de cuong bo sung, muc 1.2).

    PYTHONPATH=src python scripts/select_label_audit.py --out data/manifests/benign_audit_120.csv

- Tong the: moi goi lanh tinh trong split_v1.csv, khong phan biet train/val/test.
- Mau: 20 goi cho moi cap (he sinh thai, nhom luot tai). Goi duoc xao tron voi seed co dinh, roi lay
  lan luot den khi du tung nhom. Khong dung ket qua cua GuardDog, ML hay LLM.
- Nhom luot tai theo nguong cua select_benign_*.py (>=100k, >=1k, <1k moi thang). Manifest khong luu
  nhom, nen script tra lai luot tai 30 ngay truoc ngay thu thap metadata. Goi sat nguong co the khac
  nhom goc.
- Chi gui ten goi toi api.npmjs.org va pypistats.org.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from kltn.evaluation.compare import match_key

SEED, PER_GROUP = 42, 20
BUCKETS = (("popular", 100_000), ("medium", 1_000), ("small", 0))
WINDOW = {"npm": ("2026-10-12", "2026-11-10"), "pypi": ("2026-10-20", "2026-11-18")}
FIELDS = ("number", "sample_id", "ecosystem", "package", "version", "bucket", "downloads_30d")


def bucket_of(downloads: int) -> str:
    return next(name for name, floor in BUCKETS if downloads >= floor)


def get_json(url: str, tries: int = 6) -> dict | None:
    request = urllib.request.Request(url, headers={"User-Agent": "kltn-label-audit/1.0"})
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            if exc.code != 429 and exc.code < 500:
                raise
        except OSError:
            pass
        time.sleep(3 * 2 ** attempt)
    raise RuntimeError(f"no answer from {urllib.parse.urlsplit(url).hostname}")


def monthly_downloads(ecosystem: str, package: str) -> int:
    """Downloads in the 30 days before the metadata was collected; unknown packages count as 0."""
    start, end = WINDOW[ecosystem]
    if ecosystem == "npm":
        name = urllib.parse.quote(package, safe="@/")
        answer = get_json(f"https://api.npmjs.org/downloads/point/{start}:{end}/{name}")
        return int((answer or {}).get("downloads") or 0)
    name = urllib.parse.quote(match_key(f"pypi:{package}@0")[5:-2])
    answer = get_json(f"https://pypistats.org/api/packages/{name}/overall?mirrors=false")
    return sum(day["downloads"] for day in (answer or {}).get("data", [])
               if start <= day["date"] <= end)


def choose(rows: list[dict], lookup, per_group: int = PER_GROUP, seed: int = SEED) -> list[dict]:
    """First ``per_group`` packages of every ecosystem and bucket, in one seeded random order."""
    order = sorted(rows, key=lambda r: r["sample_id"])
    random.Random(seed).shuffle(order)
    chosen, count = [], Counter()
    for ecosystem in ("npm", "pypi"):
        for row in (r for r in order if r["ecosystem"] == ecosystem):
            if all(count[ecosystem, name] >= per_group for name, _ in BUCKETS):
                break
            downloads = lookup(ecosystem, row["package"])
            bucket = bucket_of(downloads)
            if count[ecosystem, bucket] < per_group:
                count[ecosystem, bucket] += 1
                chosen.append({**row, "bucket": bucket, "downloads_30d": downloads})
        missing = [name for name, _ in BUCKETS if count[ecosystem, name] < per_group]
        if missing:
            raise ValueError(f"{ecosystem}: not enough packages in {missing}")
    # Mixed order, so tiredness at the end does not fall on one ecosystem or bucket.
    random.Random(seed + 1).shuffle(chosen)
    return [{**row, "number": number} for number, row in enumerate(chosen, 1)]


def benign_packages(root: Path = ROOT) -> list[dict]:
    def read(name: str) -> list[dict]:
        with (root / "data/manifests" / name).open(encoding="utf-8", newline="") as source:
            return list(csv.DictReader(source))

    listed = {match_key(r["sample_id"]) for r in read("split_v1.csv") if r["label"] == "benign"}
    rows = [r for name in ("benign_npm_manifest.csv", "benign_pypi_manifest.csv")
            for r in read(name) if match_key(r["sample_id"]) in listed]
    if len(rows) != len(listed):
        raise ValueError(f"{len(listed)} benign packages in the split, {len(rows)} in the manifests")
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    def lookup(ecosystem: str, package: str) -> int:
        downloads = monthly_downloads(ecosystem, package)
        print(f"{ecosystem}:{package} {downloads}", file=sys.stderr, flush=True)
        time.sleep(0.2 if ecosystem == "npm" else 1.0)
        return downloads

    chosen = choose(benign_packages(), lookup)
    with args.out.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, FIELDS, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(chosen)
    print(f"Da ghi {len(chosen)} goi vao {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
