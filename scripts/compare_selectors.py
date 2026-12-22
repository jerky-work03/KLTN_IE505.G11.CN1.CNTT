"""So sanh hai phien ban bo chon file tren cung cac goi, khong goi LLM (gop y PR #19).

    PYTHONPATH=src python scripts/compare_selectors.py --part train \
      --old <ban cu>/src/kltn/llm/selector.py --jobs ~/kltn-runs/<run>/jobs.json \
      --guarddog <guarddog_predictions.jsonl hoac thu muc run> --out <file>.json

Thuoc do: canh bao ``threat-*`` cua GuardDog co file va dong, doc lap voi bo mau do ma selector
dung de chon file. Voi moi goi doc, dem canh bao nao nam trong noi dung LLM se thay. GuardDog chi
dung de cham, khong bao gio dung de chon file. Canh bao khong phai vi tri chinh xac cua ma doc,
nen day la thuoc do gan dung. Tap test khong duoc doc. Archive chi doc trong bo nho.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import json
import statistics
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from kltn.data.archive import read_archive
from kltn.evaluation.compare import match_key
from kltn.llm import selector as new_selector

_old = None


def load_module(path: Path):
    spec = importlib.util.spec_from_file_location("old_selector", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["old_selector"] = module
    spec.loader.exec_module(module)
    return module


def threat_locations(evidence: list[dict]) -> list[tuple[str, int]]:
    """(path as scanned, 1-based line) of every distinct threat finding."""
    found = set()
    for item in evidence or []:
        if str(item.get("rule", "")).startswith("threat"):
            path, _, line = str(item.get("location", "")).rpartition(":")
            if path and line.isdigit():
                found.add((path, int(line)))
    return sorted(found)


def match_file(location: str, paths: list[str]) -> str | None:
    """Package file named by a GuardDog location, which has extraction folders in front."""
    hits = [p for p in paths if location == p or location.endswith("/" + p)]
    return max(hits, key=len) if hits else None


def visible(line: str, shown: str) -> bool:
    text = line.strip()[:80]
    return bool(text) and text in shown


def measure(selection, findings: list[tuple[str, str]]) -> dict:
    shown = {item.path: item.text for item in selection.files}
    return {"coverage": selection.coverage, "tokens": selection.total_tokens,
            "complete": not any(r == "budget" for _, r in selection.omitted)
            and not any(f.truncated for f in selection.files),
            "file": sum(path in shown for path, _ in findings),
            "line": sum(path in shown and visible(line, shown[path]) for path, line in findings)}


def _init(old_path: str) -> None:
    global _old
    _old = load_module(Path(old_path))


def _one(task: tuple) -> dict:
    job, label, locations = task
    content = read_archive(job["archive_path"])
    texts = {f.path: f.text() for f in content.files}
    findings, unmatched = [], 0
    for location, number in locations:
        path = match_file(location, list(texts))
        lines = (texts[path] or "").splitlines() if path else []
        if path and path.lower().endswith(new_selector.CODE_EXT) and 0 < number <= len(lines) \
                and lines[number - 1].strip():
            findings.append((path, lines[number - 1]))
        else:
            unmatched += 1
    old = _old.select_files(content, job["ecosystem"])
    started = time.perf_counter()
    new = new_selector.select_files(content, job["ecosystem"])
    return {"sample_id": job["sample_id"], "ecosystem": job["ecosystem"], "label": label,
            "findings": len(findings), "unmatched": unmatched, "old": measure(old, findings),
            "new": measure(new, findings), "seconds": round(time.perf_counter() - started, 3)}


def summarize(rows: list[dict]) -> dict:
    with_findings = [r for r in rows if r["findings"]]
    out = {"packages": len(rows), "with_findings": len(with_findings)}
    for version in ("old", "new"):
        out[version] = {
            "coverage_mean": round(statistics.fmean(r[version]["coverage"] for r in rows), 3)
            if rows else None,
            "tokens_mean": round(statistics.fmean(r[version]["tokens"] for r in rows))
            if rows else None,
            "any_file_shown": sum(r[version]["file"] > 0 for r in with_findings),
            "any_line_shown": sum(r[version]["line"] > 0 for r in with_findings),
            "line_share_mean": round(statistics.fmean(
                r[version]["line"] / r["findings"] for r in with_findings), 3)
            if with_findings else None}
    out["gained"] = [r["sample_id"] for r in with_findings
                     if r["new"]["line"] > 0 and not r["old"]["line"]]
    out["lost"] = [r["sample_id"] for r in with_findings
                   if r["old"]["line"] > 0 and not r["new"]["line"]]
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--part", choices=("train", "val"), required=True)
    parser.add_argument("--old", type=Path, required=True)
    parser.add_argument("--jobs", type=Path, required=True)
    parser.add_argument("--guarddog", type=Path, required=True)
    parser.add_argument("--split", type=Path, default=ROOT / "data/manifests/split_v1.csv")
    parser.add_argument("--benign-sample", type=int, default=100,
                        help="so goi lanh tinh, chon theo hash cua sample_id")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    with args.split.open(encoding="utf-8", newline="") as source:
        labels = {match_key(r["sample_id"]): r["label"] for r in csv.DictReader(source)
                  if r["split"] == args.part}
    folder = args.guarddog.expanduser()
    files = sorted(folder.glob("batches/batch-*/predictions.jsonl")) if folder.is_dir() \
        else [folder]
    findings = {}
    for path in files:
        with path.open(encoding="utf-8") as source:
            for line in source:
                record = json.loads(line)
                key = match_key(record["sample_id"])
                if labels.get(key) == "malicious":
                    findings[key] = threat_locations(record.get("evidence"))
    jobs = json.loads(args.jobs.expanduser().read_text(encoding="utf-8"))
    tasks = [(j, labels[match_key(j["sample_id"])], findings.get(match_key(j["sample_id"]), []))
             for j in jobs if match_key(j["sample_id"]) in labels]
    benign = sorted((t for t in tasks if t[1] == "benign"), key=lambda t: hashlib.sha256(
        match_key(t[0]["sample_id"]).encode()).hexdigest())
    tasks = [t for t in tasks if t[1] == "malicious"] + benign[:args.benign_sample]
    with ProcessPoolExecutor(args.workers, initializer=_init,
                             initargs=(str(args.old.expanduser()),)) as pool:
        rows = list(pool.map(_one, tasks, chunksize=8))
    scopes = {}
    for name in ("npm/malicious", "npm/benign", "pypi/malicious", "pypi/benign", "malicious"):
        ecosystem, _, label = name.rpartition("/")
        subset = [r for r in rows if r["label"] == label
                  and (not ecosystem or r["ecosystem"] == ecosystem)]
        scopes[name] = summarize(subset)
        scopes[f"{name} (khong vua ngan sach o ban cu)"] = summarize(
            [r for r in subset if not r["old"]["complete"]])
    result = {"part": args.part, "old_version": load_module(args.old.expanduser()).SELECTOR_VERSION,
              "new_version": new_selector.SELECTOR_VERSION,
              "unmatched_findings": sum(r["unmatched"] for r in rows),
              "slowest_seconds": max(r["seconds"] for r in rows), "scopes": scopes, "rows": rows}
    args.out.expanduser().write_text(json.dumps(result) + "\n", encoding="utf-8")
    for name, scope in scopes.items():
        print(name, json.dumps({k: (len(v) if isinstance(v, list) else v)
                                for k, v in scope.items()}))
    print("unmatched", result["unmatched_findings"], "slowest", result["slowest_seconds"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
