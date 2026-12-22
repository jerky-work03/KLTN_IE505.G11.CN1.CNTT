"""Kiem tra cach doi chieu vi tri GuardDog cua scripts/compare_selectors.py."""

import importlib.util
from pathlib import Path

_PATH = Path(__file__).resolve().parents[2] / "scripts/compare_selectors.py"
_spec = importlib.util.spec_from_file_location("compare_selectors", _PATH)
compare = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(compare)


def test_only_threat_findings_with_a_line_are_used():
    evidence = [{"rule": "threat-a", "location": "tmp/x/p/a.py:3"},
                {"rule": "threat-b", "location": "tmp/x/p/a.py:3"},
                {"rule": "capability-c", "location": "tmp/x/p/b.py:1"},
                {"rule": "threat-d", "location": "nowhere"}]
    assert compare.threat_locations(evidence) == [("tmp/x/p/a.py", 3)]


def test_location_matches_the_longest_package_path():
    paths = ["a.py", "lib/a.py", "b.py"]
    assert compare.match_file("tmp/x/pkg/lib/a.py", paths) == "lib/a.py"
    assert compare.match_file("tmp/x/pkg/zza.py", paths) is None


def test_summary_counts_gained_and_lost_packages():
    def row(name, old, new):
        side = {"coverage": 0.5, "tokens": 10, "complete": False, "file": 1}
        return {"sample_id": name, "findings": 2, "old": {**side, "line": old},
                "new": {**side, "line": new}}

    result = compare.summarize([row("a", 0, 2), row("b", 1, 0), row("c", 1, 1)])
    assert (result["gained"], result["lost"]) == (["a"], ["b"])
    assert result["old"]["any_line_shown"] == 2 and result["new"]["line_share_mean"] == 0.5
