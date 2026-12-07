"""Export a GuardDog batch run as project predictions (JSONL).

Usage:
  python scripts/guarddog/export_predictions.py <run_dir> <output.jsonl> [--min-risk-label L]

Without --min-risk-label every completed scan stays ``inconclusive`` (decision rule not
selected yet). Choose the rule on train/validation data only, never on the test set.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from kltn.baselines.guarddog import RISK_ORDER, DecisionRule, export_predictions  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--min-risk-label", choices=RISK_ORDER[1:])
    args = parser.parse_args(argv)
    rule = DecisionRule(args.min_risk_label) if args.min_risk_label else None
    counts = export_predictions(args.run_dir, args.output, rule)
    print(json.dumps({"rule": rule.name if rule else None, "counts": counts}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
