"""Download exactly the PyPI archives listed in a committed manifest (no re-selection).

Unlike scripts/select_benign_pypi.py, this script does NOT pick packages again:
it reads data/manifests/benign_pypi_manifest.csv and fetches each row's
artifact_filename for package==version from PyPI, then checks it against the
manifest's sha256. It never extracts, installs, builds or executes anything.

Usage (stdlib only):
  python3 fetch_manifest_pypi.py --manifest benign_pypi_manifest.csv --out-dir <dir> [--workers 4]

Rerun the same command to resume: files that already match their hash are kept.
Results go to <out-dir>/fetch_results.csv; a row that cannot be fetched or does
not match is recorded as an error and is never replaced by another package.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import datetime as dt
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PYPI_JSON = "https://pypi.org/pypi/{name}/{version}/json"
ALLOWED_HOSTS = {"files.pythonhosted.org"}
MAX_BYTES = 100 * 1024 * 1024
USER_AGENT = "kltn-research-fetch/1.0 (static analysis dataset; no install)"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(newurl, code, f"redirect refused: {newurl}", headers, fp)


OPENER = urllib.request.build_opener(NoRedirect)


def _get(url: str, retries: int = 3) -> bytes:
    last: Exception | None = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with OPENER.open(req, timeout=120) as resp:
                data = resp.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise RuntimeError("file larger than limit")
            return data
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise
            last = exc
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            last = exc
        time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"request failed after {retries} tries: {last}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_one(row: dict, out_dir: Path) -> dict:
    name, version = row["package"], row["version"]
    filename, expected = row["artifact_filename"], row["sha256"].lower()
    result = {"sample_id": row["sample_id"], "package": name, "version": version,
              "artifact_filename": filename, "sha256_expected": expected,
              "sha256_actual": "", "path": "", "status": "", "error": ""}
    if not filename or "/" in filename or "\\" in filename or filename.startswith("."):
        return {**result, "status": "error", "error": "unsafe artifact_filename"}
    target = out_dir / "raw" / "pypi" / filename
    rel = target.relative_to(out_dir).as_posix()
    if target.exists() and sha256_file(target) == expected:
        return {**result, "sha256_actual": expected, "path": rel, "status": "ok_existing"}
    try:
        doc = json.loads(_get(PYPI_JSON.format(name=urllib.parse.quote(name, safe=""),
                                               version=urllib.parse.quote(version, safe=""))))
    except urllib.error.HTTPError as exc:
        return {**result, "status": "error", "error": f"metadata HTTP {exc.code}"}
    except Exception as exc:  # noqa: BLE001
        return {**result, "status": "error", "error": f"metadata: {exc}"}
    match = [u for u in doc.get("urls", []) if u.get("filename") == filename]
    if not match:
        return {**result, "status": "error", "error": "artifact not listed on PyPI (removed/yanked?)"}
    info = match[0]
    published = (info.get("digests") or {}).get("sha256", "").lower()
    if published != expected:
        return {**result, "status": "error", "error": "PyPI digest differs from manifest"}
    url = info.get("url", "")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        return {**result, "status": "error", "error": f"unexpected download host: {parsed.hostname}"}
    try:
        data = _get(url)
    except Exception as exc:  # noqa: BLE001
        return {**result, "status": "error", "error": f"download: {exc}"}
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        return {**result, "sha256_actual": actual, "status": "error", "error": "sha256 mismatch"}
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".part")
    tmp.write_bytes(data)
    os.replace(tmp, target)
    return {**result, "sha256_actual": actual, "path": rel, "status": "ok_downloaded"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--workers", type=int, default=4, choices=range(1, 9))
    args = ap.parse_args(argv)

    with args.manifest.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f, strict=True))
    ids = [r["sample_id"] for r in rows]
    if len(ids) != len(set(ids)):
        print("manifest has duplicate sample_id", file=sys.stderr)
        return 2
    args.out_dir.mkdir(parents=True, exist_ok=True)
    manifest_sha = sha256_file(args.manifest)
    started = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

    results: list[dict] = []
    with cf.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(fetch_one, r, args.out_dir) for r in rows]
        for i, fut in enumerate(cf.as_completed(futures), 1):
            results.append(fut.result())
            if i % 50 == 0 or i == len(rows):
                errs = sum(1 for r in results if r["status"] == "error")
                print(f"{i}/{len(rows)} done, {errs} errors", flush=True)

    order = {sid: n for n, sid in enumerate(ids)}
    results.sort(key=lambda r: order[r["sample_id"]])
    with (args.out_dir / "fetch_results.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        w.writeheader()
        w.writerows(results)
    summary = {
        "manifest": args.manifest.name, "manifest_sha256": manifest_sha,
        "started_at": started,
        "finished_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "total": len(results),
        "ok": sum(1 for r in results if r["status"].startswith("ok")),
        "errors": sum(1 for r in results if r["status"] == "error"),
        "extracted_or_executed": False,
    }
    (args.out_dir / "fetch_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0 if summary["errors"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
