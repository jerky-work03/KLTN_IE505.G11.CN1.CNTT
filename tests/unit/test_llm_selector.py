import json

import pytest

from kltn.data.archive import ArchiveContent, ArchiveFile
from kltn.llm.selector import (
    SelectorConfig,
    estimate_tokens,
    find_signals,
    select_files,
    signal_score,
)


def _file(path, text="x = 1\n", data=...):
    raw = text.encode("utf-8")
    return ArchiveFile(path=path, size=len(raw), data=raw if data is ... else data)


def _pkg(files, source="evil-malware-1.0.tgz", **kwargs):
    return ArchiveContent(source=source, files=files, **kwargs)


def _paths(selection):
    return [item.path for item in selection.files]


def test_npm_priority_manifest_then_entry_points_then_code_then_low_priority():
    manifest = json.dumps({"main": "lib/index.js",
                           "scripts": {"postinstall": "node ./setup/run.js"}})
    content = _pkg([_file("tests/a.js"), _file("zzz.js"), _file("lib/index.js"),
                    _file("package.json", manifest), _file("setup/run.js"), _file("a.js")])
    selection = select_files(content, "npm")
    assert _paths(selection) == ["package.json", "lib/index.js", "setup/run.js", "a.js",
                                 "zzz.js", "tests/a.js"]
    assert [item.tier for item in selection.files] == [0, 1, 1, 3, 3, 4]


def test_one_infected_file_in_a_copied_library_is_shown_first():
    filler = "\n".join(f"value_{i} = {i}" for i in range(400))
    files = [_file(f"lib/a{i:03}.py", f"import requests\nrequests.get(u)\n{filler}")
             for i in range(60)]
    payload = "import os, base64\nexec(base64.b64decode(p))\nos.system(c)\n"
    for path in ("lib/deep/er/sass.py", "lib/tests/data/sass.py"):
        selection = select_files(_pkg([*files, _file("setup.py"), _file(path, payload)]), "pypi")
        assert _paths(selection)[:2] == ["setup.py", path]


def test_repeated_weak_signals_do_not_outrank_distinct_strong_ones():
    weak = find_signals("fetch(a)\n" * 500)
    strong = find_signals("eval(atob(x))\n")
    assert signal_score(weak) == 1 and signal_score(strong) == 4


def test_long_file_keeps_its_start_and_the_lines_around_a_signal():
    lines = [f"line_{i} = {i}" for i in range(5000)]
    lines[2500] = "os.system(cmd)"
    selection = select_files(_pkg([_file("a.py", "\n".join(lines))]), "pypi",
                             SelectorConfig(max_tokens=1000, max_file_tokens=1000))
    item = selection.files[0]
    assert item.truncated and item.tokens <= 1000
    assert item.text.startswith("line_0 = 0") and "os.system(cmd)" in item.text
    assert "line_2499 = 2499" in item.text and "line_2501 = 2501" in item.text
    assert "omitted ...]" in item.text


def test_payload_hidden_behind_padding_stays_visible():
    line = "x = 1;" + " " * 9000 + "exec(__import__('base64').b64decode(p))"
    text = select_files(_pkg([_file("a.py", line)]), "pypi").files[0].text
    assert text.startswith("x = 1;") and "b64decode(p)" in text and len(text) < 2200


def test_order_does_not_depend_on_archive_member_order():
    files = [_file("b.js"), _file("a.js"), _file("c/d.js"), _file("package.json", "{}")]
    forward = select_files(_pkg(files), "npm")
    backward = select_files(_pkg(list(reversed(files))), "npm")
    assert _paths(forward) == _paths(backward) and forward.digest == backward.digest


def test_pypi_manifest_and_package_init_come_first():
    content = _pkg([_file("pkg/util.py"), _file("setup.py"), _file("pkg/__init__.py"),
                    _file("pkg/deep/__init__.py"), _file("README.md", "docs")])
    selection = select_files(content, "pypi")
    assert _paths(selection) == ["setup.py", "pkg/__init__.py", "pkg/util.py",
                                 "pkg/deep/__init__.py"]
    assert ("README.md", "not_code") in selection.omitted


def test_exclusions_are_recorded_with_reasons():
    content = _pkg([_file("package.json", "{}"), _file("package-lock.json", "{}"),
                    _file("big.js", data=None), _file("blank.js", "  \n"),
                    _file("logo.png", "x"), _file("ok.js")])
    selection = select_files(content, "npm")
    assert dict(selection.omitted) == {"package-lock.json": "lockfile",
                                       "big.js": "binary_or_unread", "blank.js": "empty",
                                       "logo.png": "not_code"}
    assert _paths(selection) == ["package.json", "ok.js"]


def test_budget_limits_total_and_records_what_was_dropped():
    big = "\n".join(f"line_{i} = {i}" for i in range(2000))
    content = _pkg([_file("a.js", big), _file("b.js", big), _file("c.js", big)])
    config = SelectorConfig(max_tokens=1500, max_file_tokens=1000, min_file_tokens=100)
    selection = select_files(content, "npm", config)
    assert selection.total_tokens <= 1500
    assert selection.files[0].truncated and "characters omitted" in selection.files[0].text
    assert selection.files[0].text.startswith("line_0 = 0")
    assert selection.files[0].text.rstrip().endswith("line_1999 = 1999")
    assert ("c.js", "budget") in selection.omitted
    assert 0 < selection.coverage < 1


def test_long_lines_are_cut_with_a_marker():
    payload = "A" * 10000
    selection = select_files(_pkg([_file("a.js", f"x='{payload}'")]), "npm",
                             SelectorConfig(max_line_chars=200, max_file_tokens=4000))
    text = selection.files[0].text
    assert len(text) < 400 and "...[+" in text


def test_selection_never_uses_archive_name_and_digest_tracks_content():
    content = _pkg([_file("a.js", "one")], source="LABEL-malicious-sample.tgz")
    selection = select_files(content, "npm")
    assert "LABEL" not in selection.digest
    assert all("LABEL" not in item.path + item.text for item in selection.files)
    changed = select_files(_pkg([_file("a.js", "two")]), "npm")
    assert changed.digest != selection.digest


def test_broken_manifest_does_not_crash_and_archive_flags_are_kept():
    content = _pkg([_file("package.json", "{not json"), _file("a.js")],
                   truncated=True, error="partial", skipped=[("x", "symlink")])
    selection = select_files(content, "npm")
    assert _paths(selection) == ["package.json", "a.js"]
    assert selection.archive_truncated and selection.archive_error
    assert selection.archive_skipped == 1


def test_empty_package_has_full_coverage_and_unknown_ecosystem_is_rejected():
    assert select_files(_pkg([]), "npm").coverage == 1.0
    with pytest.raises(ValueError, match="ecosystem"):
        select_files(_pkg([]), "cargo")


def test_config_is_validated_and_estimate_is_conservative():
    with pytest.raises(ValueError, match="min_file_tokens"):
        SelectorConfig(min_file_tokens=0)
    with pytest.raises(ValueError, match="positive"):
        SelectorConfig(max_tokens=0)
    assert estimate_tokens("abc") == 1 and estimate_tokens("abcd") == 2
