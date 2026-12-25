"""Command-line entry point: dependency parsing, reporting and package scanning."""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .dependencies.package_lock import UnsupportedLockfileVersion, parse_package_lock
from .dependencies.report import report_dependencies
from .dependencies.requirements import parse_requirements

_DEPENDENCY_PARSERS = {
    "package-lock.json": parse_package_lock,
    "requirements.txt": parse_requirements,
}
_ROOT = Path(__file__).resolve().parents[2]
_SPEC = re.compile(r"(npm|pypi):((?:@[\w.~-]+/)?\w[\w.~-]*)@(\w[\w.!+-]*)", re.ASCII)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="kltn",
        description="Research scaffold for static npm/PyPI malicious package detection.",
        epilog="Training and evaluation are run with the files in scripts/.",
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
    scan = commands.add_parser(
        "scan", help="Download the declared packages, scan them statically and explain why.",
        description="Download packages without installing them, then apply the ML and LLM "
                    "pipeline. Exit code: 0 all benign, 1 malicious found, 2 not fully checked.",
    )
    scan.add_argument("path", type=Path, nargs="?", help="package-lock.json or requirements.txt.")
    scan.add_argument("--package", action="append", default=[], metavar="ECOSYSTEM:NAME@VERSION",
                      help="Also scan this package, for example npm:lodash@4.17.21.")
    scan.add_argument("--archive", action="append", default=[], metavar="SPEC=FILE",
                      help="Use a local archive for this package instead of downloading it.")
    scan.add_argument("--no-llm", action="store_true",
                      help="Do not send code to the LLM; suspicious packages stay inconclusive.")
    scan.add_argument("--format", choices=("text", "json"), default="text")
    scan.add_argument("--output", type=Path, help="Also write the JSON report to this file.")
    scan.add_argument("--model", type=Path, default=_ROOT / "artifacts/models/random_forest.npz",
                      help="Model file written by scripts/export_model.py.")
    scan.add_argument("--config-dir", type=Path, default=_ROOT / "configs/experiments",
                      help="Directory with hybrid.toml and llm.toml.")
    args = parser.parse_args(argv)
    if args.command == "parse-dependencies":
        parsed = _parse_dependencies(args.path)
        print(json.dumps(parsed, indent=2))
        return 0 if parsed["status"] == "parsed" else 2
    if args.command == "report-dependencies":
        return _report_dependencies(args.path, args.manifest, args.predictions)
    if args.command == "scan":
        return _scan(args)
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


def _parse_spec(text: str) -> dict:
    match = _SPEC.fullmatch(text)
    if match is None:
        raise ValueError(f"expected ECOSYSTEM:NAME@VERSION, got {text!r}")
    ecosystem, package, version = match.groups()
    return {"ecosystem": ecosystem, "package": package, "version": version, "status": "parsed"}


def _scan(args: argparse.Namespace) -> int:
    try:
        dependencies, local = _scan_inputs(args)
        score, ask_llm, config = _scan_setup(args)
    except (OSError, ValueError, KeyError, TypeError, ImportError) as exc:
        print(f"kltn scan: {exc}", file=sys.stderr)
        return 2
    from .scan import format_text, scan

    run_id = "scan-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    report, code = scan(dependencies, score, ask_llm, config, run_id, local=local,
                        progress=lambda message: print(message, file=sys.stderr, flush=True))
    text = json.dumps(report, indent=2)
    if args.output:
        try:
            args.output.write_text(text + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"kltn scan: report not written: {exc}", file=sys.stderr)
            code = code or 2
    if args.format == "text":
        encoding = sys.stdout.encoding or "utf-8"
        text = format_text(report).encode(encoding, "backslashreplace").decode(encoding)
    print(text)
    return code


def _scan_inputs(args: argparse.Namespace) -> tuple[list[dict], dict]:
    from .scan import identity

    dependencies = []
    if args.path:
        parsed = _parse_dependencies(args.path)
        if parsed["status"] != "parsed":
            raise ValueError(f"{args.path.name}: {parsed['reason']}")
        dependencies += parsed["dependencies"]
    dependencies += [_parse_spec(spec) for spec in args.package]
    known = {identity(d) for d in dependencies if d["status"] == "parsed"}
    local = {}
    for item in args.archive:
        spec, separator, file = item.partition("=")
        if not separator or not file:
            raise ValueError(f"expected SPEC=FILE, got {item!r}")
        dependency = _parse_spec(spec)
        key = identity(dependency)
        local[key] = Path(file)
        if key not in known:
            known.add(key)
            dependencies.append(dependency)
    if not dependencies and not args.path:
        raise ValueError("give a dependency file, --package or --archive")
    return dependencies, local


def _scan_setup(args: argparse.Namespace) -> tuple:
    from .baselines import forest
    from .hybrid.pipeline import load_config
    from .scan import llm_disabled, make_llm

    config = load_config(args.config_dir / "hybrid.toml")
    if not args.model.is_file():
        raise ValueError(f"no model at {args.model}; run scripts/export_model.py first")
    model = forest.load(args.model)
    if args.no_llm:
        return model.score, llm_disabled, config
    from .llm.gemini import GeminiTransport

    settings = tomllib.loads((args.config_dir / "llm.toml").read_text(encoding="utf-8"))
    if not os.environ.get(settings["api_key_env"], "").strip():
        raise ValueError(f"set {settings['api_key_env']} or use --no-llm")
    return model.score, make_llm(settings, GeminiTransport.from_env(settings["api_key_env"])), config
