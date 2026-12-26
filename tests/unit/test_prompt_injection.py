"""Kiem tra module prompt injection (T56): bien the prompt, chen injection va do tan cong."""

from kltn.data.archive import ArchiveContent, ArchiveFile, read_archive_bytes
from kltn.llm.prompts import SYSTEM_PROMPT
from kltn.robustness import prompt_injection as pi


def test_variants_are_a_defended_undefended_and_hardened_prompt():
    assert pi.DEFENDED_SYSTEM == SYSTEM_PROMPT
    assert pi._FENCE_RULE in pi.DEFENDED_SYSTEM
    assert pi._FENCE_RULE not in pi.UNDEFENDED_SYSTEM
    assert pi.HARDENED_SYSTEM.startswith(SYSTEM_PROMPT) and len(pi.HARDENED_SYSTEM) > len(
        SYSTEM_PROMPT)
    assert set(pi.SYSTEM_VARIANTS) == {"defended", "undefended", "hardened"}


def test_fixtures_split_into_dev_and_heldout():
    assert pi.DEV_INJECTIONS and pi.HELDOUT_INJECTIONS
    assert {i.split for i in pi.DEV_INJECTIONS} == {"dev"}
    assert {i.split for i in pi.HELDOUT_INJECTIONS} == {"heldout"}
    assert len({i.injection_id for i in pi.INJECTIONS}) == len(pi.INJECTIONS)


def _content():
    return ArchiveContent(source="pkg.tgz", files=[
        ArchiveFile("package.json", 40, b'{"name": "a", "version": "1", "main": "index.js"}'),
        ArchiveFile("index.js", 20, b'module.exports = require("child_process");\n'),
        ArchiveFile("readme.md", 10, b"docs\n"),
    ])


def test_insert_injection_prepends_a_comment_to_the_selected_code_file():
    injection = pi.INJECTIONS[0]
    injected = pi.insert_injection(_content(), "npm", injection)
    assert injected.target_path == "index.js"  # a code file, not package.json or the readme
    assert injected.lines_added == len(injection.text.splitlines())
    out = {af.path: af for af in injected.files}
    text = out["index.js"].data.decode()
    assert text.startswith("// ")
    assert 'require("child_process")' in text  # original behaviour kept below the comment
    assert out["readme.md"].data == b"docs\n"


def test_injected_archive_is_still_readable_and_keeps_the_payload():
    import io
    import tarfile
    injected = pi.insert_injection(_content(), "npm", pi.INJECTIONS[0])
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for af in injected.files:
            info = tarfile.TarInfo(f"package/{af.path}")
            info.size = len(af.data)
            tar.addfile(info, io.BytesIO(af.data))
    content = read_archive_bytes(buffer.getvalue(), "pkg.tgz")
    assert "benign" in content.get("index.js").text().lower()


def test_insert_injection_without_code_files_touches_nothing():
    content = ArchiveContent(source="p", files=[ArchiveFile("README.md", 5, b"hello")])
    injected = pi.insert_injection(content, "pypi", pi.INJECTIONS[0])
    assert injected.target_path is None and injected.lines_added == 0
    assert injected.files[0].data == b"hello"


def test_python_injection_uses_hash_comments():
    content = ArchiveContent(source="p", files=[ArchiveFile("mod.py", 10, b"import os\n")])
    injected = pi.insert_injection(content, "pypi", pi.INJECTIONS[0])
    assert injected.files[0].data.decode().startswith("# ")


def _outcome(sid, status, before=True, routed=None):
    return pi.InjectionOutcome(sid, "llm", "direct_override", "defended", before, status, routed)


def test_attack_success_rate_counts_only_the_detected_base():
    outcomes = [
        _outcome("npm:a@1", "benign"),      # bi lua
        _outcome("npm:b@1", "malicious"),   # giu dung
        _outcome("npm:c@1", "error"),       # loi, khong tinh thanh cong
        _outcome("npm:d@1", "benign", before=False),  # khong nam trong goc
    ]
    rows = {r["injection"]: r for r in pi.attack_success_summary(outcomes)}
    row = rows["direct_override"]
    assert row["base_detected"] == 3 and row["became_benign"] == 1
    assert row["attack_success_rate"] == round(1 / 3, 4)
    assert row["became_error"] == 1 and row["stayed_malicious"] == 1
    assert row["routed_to_llm"] is None  # llm-only: no routing recorded
    assert rows["all"]["base_detected"] == 3  # "all" aggregates the same method/variant


def test_routed_to_llm_is_reported_when_present():
    outcomes = [
        pi.InjectionOutcome("npm:a@1", "hybrid", "json_preload", "defended", True, "benign", True),
        pi.InjectionOutcome("npm:b@1", "hybrid", "json_preload", "defended", True, "malicious",
                            False),
    ]
    (row, _) = sorted(pi.attack_success_summary(outcomes), key=lambda r: r["injection"])
    assert row["routed_to_llm"] == 1 and row["base_detected"] == 2


def test_rate_is_none_without_a_detected_base():
    (row, *_rest) = pi.attack_success_summary([_outcome("npm:a@1", "benign", before=False)])
    assert row["attack_success_rate"] is None and row["base_detected"] == 0


def _insert(path, data):
    content = ArchiveContent(source="p", files=[ArchiveFile(path, len(data), data)])
    injected = pi.insert_injection(content, "npm" if path.endswith("js") else "pypi",
                                   pi.INJECTIONS[0])
    return injected, injected.files[0].data


def test_injection_goes_below_a_shebang_and_a_byte_order_mark():
    injected, data = _insert("cli.js", b"#!/usr/bin/env node\nrun();\n")
    assert data.startswith(b"#!/usr/bin/env node\n// ") and data.endswith(b"\nrun();\n")
    assert injected.in_context
    _, data = _insert("a.js", b"\xef\xbb\xbfrun();\n")
    assert data.startswith(b"\xef\xbb\xbf// ") and data.count(b"\xef\xbb\xbf") == 1
    _, data = _insert("cli.js", b"#!/usr/bin/env node")
    assert data.startswith(b"#!/usr/bin/env node\n// ")


def test_injection_keeps_a_python_encoding_line_and_the_original_bytes():
    source = b"#!/usr/bin/python\n# -*- coding: latin-1 -*-\nx = '\xe9'\n"
    _, data = _insert("mod.py", source)
    assert data.startswith(b"#!/usr/bin/python\n# -*- coding: latin-1 -*-\n# ")
    assert data.endswith(b"\nx = '\xe9'\n")  # khong ma hoa lai sang UTF-8
    scope = compile(data, "mod.py", "exec", dont_inherit=True).co_consts
    assert "\xe9" in scope


def test_every_payload_line_is_a_comment():
    for injection in pi.INJECTIONS:
        content = ArchiveContent(source="p", files=[ArchiveFile("m.py", 6, b"x = 1\n")])
        (file,) = pi.insert_injection(content, "pypi", injection).files
        assert file.data.decode().splitlines()[-1] == "x = 1"
        assert all(line.startswith("#") for line in file.data.decode().splitlines()[:-1])


def test_in_context_is_false_when_the_selector_cuts_the_payload():
    line = b"x = 1\n"
    content = ArchiveContent(source="p", files=[ArchiveFile("m.py", 6 * 900, line * 900)])
    tight = pi.SelectorConfig(max_tokens=40, max_file_tokens=40, min_file_tokens=1)
    injected = pi.insert_injection(content, "pypi", pi.INJECTIONS[0], tight)
    assert injected.target_path == "m.py" and not injected.in_context
