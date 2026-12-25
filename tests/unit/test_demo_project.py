"""The demo project must stay readable by the CLI and must not be installable by accident."""

import json
from pathlib import Path

from kltn.dependencies.package_lock import parse_package_lock

PROJECT = Path(__file__).resolve().parents[2] / "demo/project"


def test_demo_lockfile_matches_the_declared_dependencies():
    declared = json.loads((PROJECT / "package.json").read_text(encoding="utf-8"))["dependencies"]
    entries = parse_package_lock((PROJECT / "package-lock.json").read_text(encoding="utf-8"))
    assert {e["package"]: e["version"] for e in entries} == declared
    assert {e["status"] for e in entries} == {"parsed"}


def test_demo_project_never_runs_install_scripts():
    assert "ignore-scripts=true" in (PROJECT / ".npmrc").read_text(encoding="utf-8").splitlines()
