"""Trich dac trung tinh cho toan bo bo du lieu (chi doc archive, khong giai nen, khong chay).

Vi du (chay tu ~/kltn-team):
  python scripts/extract_features.py \
    --malicious-selection ~/kltn-project/data/processed/selected_malicious.csv \
    --datadog-repo ~/kltn-project/data/raw/malicious-software-packages-dataset

Dau ra trong --out-dir (mac dinh data/processed, nam ngoai Git):
  samples_index.csv        moi mau 1 dong: sample_id, he sinh thai, nhan, ngay, trang thai
  features.csv             moi mau 1 dong dac trung (KHONG co cot nhan)
  features_evidence.jsonl  bang chung: dac trung nao khop o file/dong nao
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import json
import signal
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kltn.data.archive import read_archive  # noqa: E402
from kltn.features.extractor import extract_features  # noqa: E402
from kltn.features.schema import FEATURE_NAMES, FEATURE_SCHEMA_VERSION  # noqa: E402

FLAGS = ["archive_error", "empty_archive", "truncated", "metadata_missing"]


def malicious_jobs(selection: Path, repo: Path) -> list[dict]:
    jobs = []
    for r in csv.DictReader(selection.open(encoding="utf-8")):
        jobs.append({
            "sample_id": f"{r['eco']}:{r['pkg']}@{r['ver']}", "ecosystem": r["eco"],
            "label": "malicious", "category": r["cat"], "package": r["pkg"],
            "version": r["ver"], "date": r["date"], "date_kind": "discovery",
            "archive": str(repo / r["path"].lstrip("/")),
        })
    return jobs


def benign_jobs(manifest: Path, raw_dir: Path) -> list[dict]:
    index: dict[str, list[Path]] = {}
    for p in raw_dir.rglob("*"):
        if p.is_file():
            index.setdefault(p.name, []).append(p)
    jobs = []
    for r in csv.DictReader(manifest.open(encoding="utf-8")):
        cands = index.get(r["artifact_filename"], [])
        path = next((p for p in cands if p.parent.name == r["version"]), cands[0] if cands else None)
        jobs.append({
            "sample_id": r["sample_id"], "ecosystem": r["ecosystem"], "label": "benign",
            "category": "benign", "package": r["package"], "version": r["version"],
            "date": r["release_date"], "date_kind": "release",
            "archive": str(path) if path else "",
        })
    return jobs


SAMPLE_TIMEOUT = 300  # giay; goi xu ly lau hon se bi danh dau "timeout" thay vi treo ca qua trinh


class _Timeout(Exception):
    pass


def _on_alarm(signum, frame):
    raise _Timeout()


def work(job: dict) -> tuple[dict, dict, dict]:
    t0 = time.time()
    signal.signal(signal.SIGALRM, _on_alarm)
    signal.alarm(SAMPLE_TIMEOUT)
    try:
        out = _work(job)
    except _Timeout:
        print(f"  [timeout] {job['sample_id']} > {SAMPLE_TIMEOUT}s, bo qua", flush=True)
        out = ({**job, "status": "timeout"}, {}, {})
    finally:
        signal.alarm(0)
    elapsed = time.time() - t0
    if elapsed > 30:
        print(f"  [cham] {job['sample_id']}: {elapsed:.0f}s", flush=True)
    return out


def _work(job: dict) -> tuple[dict, dict, dict]:
    if not job["archive"] or not Path(job["archive"]).is_file():
        return {**job, "status": "missing_archive"}, {}, {}
    content = read_archive(job["archive"])
    res = extract_features(content, job["ecosystem"])
    status = ("archive_error" if res.flags["archive_error"]
              else "empty_archive" if res.flags["empty_archive"] else "ok")
    feats = {"sample_id": job["sample_id"], "schema_version": FEATURE_SCHEMA_VERSION,
             **{f"flag_{k}": int(res.flags[k]) for k in FLAGS}, **res.features}
    ev = {"sample_id": job["sample_id"], "files_scanned": len(res.files_scanned),
          "files_skipped": res.files_skipped[:50], "evidence": res.evidence}
    return {**job, "status": status}, feats, ev


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--malicious-selection", type=Path, required=True)
    ap.add_argument("--datadog-repo", type=Path, required=True)
    ap.add_argument("--benign-npm-manifest", type=Path,
                    default=Path("data/manifests/benign_npm_manifest.csv"))
    ap.add_argument("--benign-npm-dir", type=Path, default=Path("data/raw/benign/npm"))
    ap.add_argument("--benign-pypi-manifest", type=Path,
                    default=Path("data/manifests/benign_pypi_manifest.csv"))
    ap.add_argument("--benign-pypi-dir", type=Path, default=Path("data/raw/benign/pypi"))
    ap.add_argument("--out-dir", type=Path, default=Path("data/processed"))
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--limit", type=int, default=0,
                    help="Chay thu N mau, lay deu tu 4 nhom (npm/pypi x doc hai/lanh tinh)")
    args = ap.parse_args(argv)

    jobs = (malicious_jobs(args.malicious_selection.expanduser(), args.datadog_repo.expanduser())
            + benign_jobs(args.benign_npm_manifest, args.benign_npm_dir)
            + benign_jobs(args.benign_pypi_manifest, args.benign_pypi_dir))
    if args.limit:
        groups: dict[tuple[str, str], list[dict]] = {}
        for j in jobs:
            groups.setdefault((j["ecosystem"], j["label"]), []).append(j)
        per = max(args.limit // max(len(groups), 1), 1)
        jobs = [j for g in groups.values() for j in g[:per]]
    print(f"Tong so mau: {len(jobs)}")
    args.out_dir.mkdir(parents=True, exist_ok=True)
    index_rows, feat_rows = [], []
    start = time.time()
    with (args.out_dir / "features_evidence.jsonl").open("w", encoding="utf-8") as ev_out, \
            concurrent.futures.ProcessPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(work, j) for j in jobs]
        # as_completed: in tien do theo goi xong truoc, mot goi cham khong chan ca hang doi
        for i, fut in enumerate(concurrent.futures.as_completed(futures), 1):
            idx, feats, ev = fut.result()
            index_rows.append(idx)
            if feats:
                feat_rows.append(feats)
                ev_out.write(json.dumps(ev, ensure_ascii=False) + "\n")
            if i % 100 == 0:
                print(f"  da xu ly {i}/{len(jobs)} ({time.time() - start:.0f}s)", flush=True)
    order = {j["sample_id"]: n for n, j in enumerate(jobs)}
    index_rows.sort(key=lambda r: order[r["sample_id"]])
    feat_rows.sort(key=lambda r: order[r["sample_id"]])

    index_fields = ["sample_id", "ecosystem", "label", "category", "package", "version",
                    "date", "date_kind", "status", "archive"]
    with (args.out_dir / "samples_index.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=index_fields, lineterminator="\n")
        w.writeheader()
        w.writerows(index_rows)
    feat_fields = ["sample_id", "schema_version"] + [f"flag_{k}" for k in FLAGS] + FEATURE_NAMES
    with (args.out_dir / "features.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=feat_fields, lineterminator="\n")
        w.writeheader()
        w.writerows(feat_rows)

    print("\n=== Tong ket ===")
    status: dict[str, int] = {}
    for r in index_rows:
        key = f"{r['ecosystem']}/{r['label']}/{r['status']}"
        status[key] = status.get(key, 0) + 1
    for k in sorted(status):
        print(f"  {k}: {status[k]}")
    print(f"Thoi gian: {time.time() - start:.0f}s")
    print("Trung binh mot so dac trung (doc hai | lanh tinh):")
    label = {r["sample_id"]: r["label"] for r in index_rows}
    for name in ["has_install_script", "has_setup_py", "n_process_exec", "n_network",
                 "n_dynamic_eval", "n_decoded_suspicious", "n_files"]:
        vals = {"malicious": [], "benign": []}
        for r in feat_rows:
            vals[label[r["sample_id"]]].append(float(r[name]))
        m = {k: sum(v) / max(len(v), 1) for k, v in vals.items()}
        print(f"  {name:24s} {m['malicious']:10.2f} | {m['benign']:10.2f}")
    print(f"Da ghi vao {args.out_dir}/: samples_index.csv, features.csv, features_evidence.jsonl")
    return 0


if __name__ == "__main__":
    sys.exit(main())
