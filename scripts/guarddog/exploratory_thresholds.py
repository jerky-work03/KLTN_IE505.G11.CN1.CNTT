"""Exploratory per-threshold table for a finished GuardDog batch run.

Reads ``<run_dir>/batches/batch-*/predictions.jsonl`` (standard library only, so it also
runs on the analysis VM) and prints Markdown tables: scan coverage, risk-label counts per
group, and a confusion table for each candidate threshold, split by ecosystem.

This table is for understanding the data and checking the risk-label order. It must NOT be
used to choose the decision rule: the rule is chosen on validation data only. Benign
candidates are unverified, so FPR here is an upper-bound style indication, not ground truth.
A scan error on a malicious sample counts as a miss; on a candidate it is neither FP nor TN.
Only counts are printed; evidence snippets (which contain malware source) are never read.
"""

from __future__ import annotations

import argparse
import glob
import json
import sys
from pathlib import Path

RISK_ORDER = ("no_risks_detected", "low", "suspicious", "high_risk")
THRESHOLDS = RISK_ORDER[1:]


def load_records(run_dir: Path) -> list[dict]:
    files = sorted(glob.glob(str(run_dir / "batches" / "batch-*" / "predictions.jsonl")))
    if not files:
        raise FileNotFoundError(f"no predictions.jsonl under {run_dir / 'batches'}")
    records, seen = [], set()
    for name in files:
        with open(name, encoding="utf-8") as stream:
            for line in stream:
                if not line.strip():
                    continue
                record = json.loads(line)
                if record["sample_id"] in seen:
                    raise ValueError(f"duplicate sample_id {record['sample_id']!r}")
                seen.add(record["sample_id"])
                records.append(record)
    return records


def _ratio(num: int, den: int) -> str:
    return f"{num / den:.3f}" if den else "n/a"


def _table(header: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return "\n".join(lines)


def build_report(records: list[dict]) -> str:
    out: list[str] = []
    ecosystems = sorted({r["ecosystem"] for r in records})
    groups = sorted({r.get("group", "?") for r in records})

    rows = []
    for eco in ecosystems:
        for group in groups:
            sub = [r for r in records if r["ecosystem"] == eco and r.get("group") == group]
            if not sub:
                continue
            done = sum(r["scanner_status"] == "completed" for r in sub)
            rows.append([eco, group, len(sub), done, len(sub) - done,
                         _ratio(done, len(sub))])
    out += ["## Coverage", _table(
        ["ecosystem", "group", "samples", "scanned", "errors", "coverage"], rows)]

    errors: dict[str, int] = {}
    for r in records:
        if r["scanner_status"] != "completed":
            err = r.get("error")
            key = err.get("type", "unknown") if isinstance(err, dict) else "unknown"
            message = err.get("message", "") if isinstance(err, dict) else ""
            errors[f"{key}: {message}"[:80]] = errors.get(f"{key}: {message}"[:80], 0) + 1
    out += ["", "## Scan errors by type",
            _table(["error", "count"], sorted(errors.items(), key=lambda kv: -kv[1]))
            if errors else "none"]

    labels = list(RISK_ORDER) + ["other"]
    rows = []
    for eco in ecosystems:
        for group in groups:
            sub = [r for r in records if r["ecosystem"] == eco and r.get("group") == group
                   and r["scanner_status"] == "completed"]
            if not sub:
                continue
            counts = {label: 0 for label in labels}
            for r in sub:
                label = r.get("risk_label")
                counts[label if label in RISK_ORDER else "other"] += 1
            rows.append([eco, group] + [counts[label] for label in labels])
    out += ["", "## Risk label counts (scanned samples)",
            _table(["ecosystem", "group"] + labels, rows)]

    rows = []
    for eco in ecosystems:
        sub = [r for r in records if r["ecosystem"] == eco]
        pos = [r for r in sub if r.get("source_label") == "malicious"]
        neg = [r for r in sub if r.get("source_label") != "malicious"]
        neg_done = [r for r in neg if r["scanner_status"] == "completed"]
        for threshold in THRESHOLDS:
            cut = RISK_ORDER.index(threshold)

            def hit(r: dict, cut: int = cut) -> bool:
                return (r["scanner_status"] == "completed"
                        and r.get("risk_label") in RISK_ORDER
                        and RISK_ORDER.index(r["risk_label"]) >= cut)

            tp = sum(hit(r) for r in pos)
            fn = len(pos) - tp
            fp = sum(hit(r) for r in neg_done)
            tn = len(neg_done) - fp
            precision = _ratio(tp, tp + fp)
            recall = _ratio(tp, len(pos))
            f1 = (f"{2 * tp / (2 * tp + fp + fn):.3f}" if (2 * tp + fp + fn) else "n/a")
            rows.append([eco, f"risk_label>={threshold}", len(pos), tp, fn,
                         len(neg_done), fp, tn, precision, recall, f1, _ratio(fp, len(neg_done))])
    out += ["", "## Exploratory thresholds (NOT for rule selection)",
            _table(["ecosystem", "rule", "malicious", "TP", "FN(incl. errors)",
                    "scanned candidates", "FP", "TN", "precision", "recall", "F1",
                    "FPR (candidates)"], rows)]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run_dir", type=Path)
    args = parser.parse_args(argv)
    sys.stdout.write(build_report(load_records(args.run_dir)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
