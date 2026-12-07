"""Compare two finished GuardDog batch runs to check that results are reproducible.

Reads ``batches/batch-*/predictions.jsonl`` of each run (standard library only) and prints
Markdown tables: sample overlap, scan-status agreement, risk-label transitions and score
differences for the samples present in both runs. Only counts and sample IDs are printed;
evidence snippets are never read.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import sys
from pathlib import Path


def load(run_dir: Path) -> dict[str, dict]:
    files = sorted(glob.glob(str(run_dir / "batches" / "batch-*" / "predictions.jsonl")))
    if not files:
        raise FileNotFoundError(f"no predictions.jsonl under {run_dir / 'batches'}")
    records: dict[str, dict] = {}
    for name in files:
        with open(name, encoding="utf-8") as stream:
            for line in stream:
                if not line.strip():
                    continue
                record = json.loads(line)
                if record["sample_id"] in records:
                    raise ValueError(f"duplicate sample_id {record['sample_id']!r}")
                records[record["sample_id"]] = record
    return records


def _table(header: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return "\n".join(lines)


def _fingerprint(run_dir: Path) -> str:
    path = run_dir / "scanner_fingerprint.json"
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12] if path.exists() else "missing"


def compare(old: dict[str, dict], new: dict[str, dict], limit: int = 10) -> str:
    both = sorted(set(old) & set(new))
    out = ["## Overlap", _table(["measure", "samples"], [
        ["old run", len(old)], ["new run", len(new)], ["in both", len(both)],
        ["only in old", len(set(old) - set(new))],
        ["only in new", len(set(new) - set(old))],
        ["same sample_id, different sha256",
         sum(old[i]["sha256"] != new[i]["sha256"] for i in both)]])]

    status = {"both completed": 0, "both error": 0, "old completed, new error": 0,
              "old error, new completed": 0}
    transitions: dict[tuple[str, str], int] = {}
    score_equal = score_diff = 0
    max_diff = 0.0
    different: list[str] = []
    for i in both:
        o, n = old[i], new[i]
        o_ok, n_ok = o["scanner_status"] == "completed", n["scanner_status"] == "completed"
        if o_ok and n_ok:
            status["both completed"] += 1
            pair = (str(o.get("risk_label")), str(n.get("risk_label")))
            transitions[pair] = transitions.get(pair, 0) + 1
            a, b = o.get("score"), n.get("score")
            if a == b:
                score_equal += 1
            else:
                score_diff += 1
                if isinstance(a, (int, float)) and isinstance(b, (int, float)):
                    max_diff = max(max_diff, abs(a - b))
            if pair[0] != pair[1] and len(different) < limit:
                different.append(i)
        elif not o_ok and not n_ok:
            status["both error"] += 1
        elif o_ok:
            status["old completed, new error"] += 1
        else:
            status["old error, new completed"] += 1
    out += ["", "## Scan status agreement", _table(["case", "samples"], list(status.items()))]

    same = sum(c for (a, b), c in transitions.items() if a == b)
    total = sum(transitions.values())
    out += ["", "## Risk label (samples completed in both runs)",
            _table(["measure", "value"], [
                ["compared", total], ["same label", same], ["different label", total - same],
                ["same score", score_equal], ["different score", score_diff],
                ["max abs score difference", f"{max_diff:.3f}"]])]
    changed = sorted(((a, b, c) for (a, b), c in transitions.items() if a != b),
                     key=lambda t: -t[2])
    out += ["", "## Label changes (old -> new)",
            _table(["old", "new", "samples"], changed) if changed else "none"]
    if different:
        out += ["", f"First {len(different)} samples with a changed label: "
                + ", ".join(different)]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("old_run", type=Path)
    parser.add_argument("new_run", type=Path)
    args = parser.parse_args(argv)
    sys.stdout.write(f"scanner fingerprint old={_fingerprint(args.old_run)} "
                     f"new={_fingerprint(args.new_run)}\n\n")
    sys.stdout.write(compare(load(args.old_run), load(args.new_run)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
