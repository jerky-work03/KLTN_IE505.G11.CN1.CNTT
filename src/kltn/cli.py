"""Command-line entry point for local dependency parsing and reporting."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from . import __version__
from .dependencies.package_lock import UnsupportedLockfileVersion, parse_package_lock
from .dependencies.report import report_dependencies
from .dependencies.requirements import parse_requirements

_DEPENDENCY_PARSERS = {
    "package-lock.json": parse_package_lock,
    "requirements.txt": parse_requirements,
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="kltn",
        description="Research scaffold for static npm/PyPI malicious package detection.",
        epilog="The scan, train and evaluate commands are not implemented yet.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command")
    dependencies = commands.add_parser(
        "parse-dependencies", help="Read package-lock.json or requirements.txt and print JSON."
    )
    dependencies.add_argument("path", type=Path, help="Local dependency file.")
    report = commands.add_parser(
        "report-dependencies", help="Report saved predictions for a local dependency file."
    )
    report.add_argument("path", type=Path, help="Local dependency file.")
    report.add_argument("--manifest", type=Path, required=True, help="Archive manifest CSV.")
    report.add_argument("--predictions", type=Path, required=True, help="Saved prediction JSONL.")
    args = parser.parse_args(argv)
    if args.command == "parse-dependencies":
        parsed = _parse_dependencies(args.path)
        print(json.dumps(parsed, indent=2))
        return 0 if parsed["status"] == "parsed" else 2
    if args.command == "report-dependencies":
        return _report_dependencies(args.path, args.manifest, args.predictions)
    parser.print_help()
    return 0


def _parse_dependencies(path: Path) -> dict:
    report = {"format": path.name, "status": "parsed", "dependencies": []}
    read_dependencies = _DEPENDENCY_PARSERS.get(path.name)
    if read_dependencies is None:
        report.update(
            status="unsupported", reason="Expected a file named package-lock.json or requirements.txt."
        )
    else:
        try:
            report["dependencies"] = read_dependencies(path.read_text(encoding="utf-8-sig"))
        except UnsupportedLockfileVersion as exc:
            report.update(status="unsupported", reason=str(exc))
        except (OSError, TypeError, ValueError, RecursionError) as exc:
            report.update(status="error", reason=str(exc))
    return report


def _report_dependencies(path: Path, manifest: Path, predictions: Path) -> int:
    parsed = _parse_dependencies(path)
    code = 2
    if parsed["status"] == "parsed":
        try:
            with predictions.open(encoding="utf-8-sig") as entries:
                report, code = report_dependencies(
                    parsed["dependencies"], manifest.read_bytes(), entries,
                )
            parsed = {"format": path.name, **report}
        except (csv.Error, OSError, ValueError, RecursionError) as exc:
            parsed = {"format": path.name, "status": "error", "reason": str(exc), "dependencies": []}
    print(json.dumps(parsed, indent=2))
    return code
