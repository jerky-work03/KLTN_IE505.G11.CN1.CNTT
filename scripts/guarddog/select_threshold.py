"""Choose the GuardDog decision rule on the validation split.

Reads ``<run_dir>/batches/batch-*/predictions.jsonl`` and the split manifest
(``sample_id, ecosystem, label, ..., split``). Only rows whose split is ``val`` are used;
test rows are dropped before any prediction is looked at, and train rows are ignored.
Standard library only, so it also runs on the analysis VM.

Criterion (agreed 14/12/2026): one rule for npm and PyPI together, the highest F1 on
validation; ties go to the lower FPR, then to the stricter rule.

Counting follows the project contract:
- the ground-truth label comes from the split manifest, never from GuardDog's
  ``source_label``;
- a scan error, or a validation sample with no prediction, is a miss for a malicious
  sample and is left out of FP/TN for a benign one (reported as coverage).
Evidence snippets (malware source) are never read.
"""

from __future__ import annotations

import argparse
import csv
import glob
import json
import re
import sys
from pathlib import Path

RISK_ORDER = ("no_risks_detected", "low", "suspicious", "high_risk")
THRESHOLDS = RISK_ORDER[1:]
SPLIT = "val"


def match_key(sample_id: str) -> str:
    """Key that joins split rows to run records despite two known id spellings.

    ``split_v0_provisional.csv`` writes npm scoped names as ``@scope@name`` and lowercases
    PyPI names, while run records use ``@scope/name`` and the original PyPI spelling. The
    key restores the npm slash and applies PEP 503 normalisation to PyPI names.
    """
    ecosystem, rest = sample_id.split(":", 1)
    name, version = rest.rsplit("@", 1)
    if ecosystem == "npm" and name.startswith("@") and "/" not in name and "@" in name[1:]:
        scope, bare = name[1:].split("@", 1)
        name = f"@{scope}/{bare}"
    elif ecosystem == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    return f"{ecosystem}:{name}@{version}"


def load_split(path: Path, split: str = SPLIT) -> dict[str, dict]:
    """Return ``match_key -> {sample_id, ecosystem, label}`` for rows of ``split`` only."""
    rows: dict[str, dict] = {}
    with path.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            if row["split"] != split:
                continue
            if row["label"] not in ("malicious", "benign"):
                raise ValueError(f"unknown label {row['label']!r} for {row['sample_id']}")
            key = match_key(row["sample_id"])
            if key in rows:
                raise ValueError(f"duplicate sample_id {row['sample_id']!r} in split")
            rows[key] = {"sample_id": row["sample_id"], "ecosystem": row["ecosystem"],
                         "label": row["label"]}
    if not rows:
        raise ValueError(f"no {split!r} rows in {path}")
    return rows


def load_outcomes(run_dir: Path, wanted: dict[str, dict]) -> dict[str, str | None]:
    """Return ``match_key -> risk_label`` (None for a scan error) for wanted samples only."""
    files = sorted(glob.glob(str(run_dir / "batches" / "batch-*" / "predictions.jsonl")))
    if not files:
        raise FileNotFoundError(f"no predictions.jsonl under {run_dir / 'batches'}")
    outcomes: dict[str, str | None] = {}
    seen: set[str] = set()
    for name in files:
        with open(name, encoding="utf-8") as stream:
            for line in stream:
                if not line.strip():
                    continue
                record = json.loads(line)
                key = match_key(record["sample_id"])
                if key in seen:
                    raise ValueError(f"duplicate sample_id {record['sample_id']!r}")
                seen.add(key)
                if key not in wanted:
                    continue
                if record.get("ecosystem") != wanted[key]["ecosystem"]:
                    raise ValueError(f"ecosystem mismatch for {record['sample_id']!r}")
                completed = record["scanner_status"] == "completed"
                label = record.get("risk_label")
                outcomes[key] = label if completed and label in RISK_ORDER else None
    return outcomes


def evaluate(truth: dict[str, dict], outcomes: dict[str, str | None],
             threshold: str, ecosystem: str | None = None) -> dict:
    cut = RISK_ORDER.index(threshold)
    tp = fn = fp = tn = benign_unscanned = 0
    for sample_id, info in truth.items():
        if ecosystem and info["ecosystem"] != ecosystem:
            continue
        label = outcomes.get(sample_id)
        flagged = label is not None and RISK_ORDER.index(label) >= cut
        if info["label"] == "malicious":
            tp += flagged
            fn += not flagged
        elif label is None:
            benign_unscanned += 1
        else:
            fp += flagged
            tn += not flagged
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"rule": f"risk_label>={threshold}", "threshold": threshold,
            "ecosystem": ecosystem or "all", "tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "benign_unscanned": benign_unscanned, "precision": precision,
            "recall": recall, "f1": f1, "fpr": fpr}


def select(rows: list[dict]) -> dict:
    """Highest F1; ties -> lower FPR; then the stricter (higher) threshold."""
    return max(rows, key=lambda r: (round(r["f1"], 12), -round(r["fpr"], 12),
                                    RISK_ORDER.index(r["threshold"])))


def build_report(truth: dict[str, dict], outcomes: dict[str, str | None]) -> tuple[str, dict]:
    pooled = [evaluate(truth, outcomes, t) for t in THRESHOLDS]
    chosen = select(pooled)
    ecosystems = sorted({info["ecosystem"] for info in truth.values()})
    per_eco = [evaluate(truth, outcomes, t, eco) for eco in ecosystems for t in THRESHOLDS]

    missing = sum(sample_id not in outcomes for sample_id in truth)
    errors = sum(sample_id in outcomes and outcomes[sample_id] is None for sample_id in truth)
    header = ["ecosystem", "rule", "TP", "FN(incl. errors)", "FP", "TN",
              "benign not scanned", "precision", "recall", "F1", "FPR"]

    def line(r: dict) -> str:
        cells = [r["ecosystem"], r["rule"], r["tp"], r["fn"], r["fp"], r["tn"],
                 r["benign_unscanned"], f"{r['precision']:.3f}", f"{r['recall']:.3f}",
                 f"{r['f1']:.3f}", f"{r['fpr']:.3f}"]
        return "| " + " | ".join(str(c) for c in cells) + " |"

    table_head = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    title = (f"## Validation ({len(truth)} samples, {errors} scan errors, "
             f"{missing} without prediction)")
    out = [title, "", *table_head, *map(line, pooled), "",
           "## Per ecosystem (information only, not used for selection)", "",
           *table_head, *map(line, per_eco), "",
           f"Selected decision rule: `{chosen['rule']}` (highest pooled F1 on validation)"]
    summary = {"split": SPLIT, "criterion": "max pooled F1; ties: lower FPR, stricter rule",
               "samples": len(truth), "scan_errors": errors, "missing_predictions": missing,
               "selected": chosen["rule"], "pooled": pooled, "per_ecosystem": per_eco}
    return "\n".join(out) + "\n", summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("split_csv", type=Path)
    parser.add_argument("--json-out", type=Path, help="also write the summary as JSON")
    args = parser.parse_args(argv)
    truth = load_split(args.split_csv)
    report, summary = build_report(truth, load_outcomes(args.run_dir, truth))
    sys.stdout.write(report)
    if args.json_out:
        args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
