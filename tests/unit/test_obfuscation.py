"""Kiem tra cac phep bien doi obfuscation (T55): bao toan hanh vi, cu phap va do do cap."""

import ast

import pytest

from kltn.data.archive import ArchiveContent, ArchiveFile
from kltn.robustness import obfuscation as o


def _value(expr: str):
    """Gia tri cua mot bieu thuc chuoi thuan (literal + noi chuoi), khong co ten."""
    return eval(expr, {"__builtins__": {}}, {})


PY_LITERALS = ['"https://pastebin.com/raw/a"', "'child_process'", '".ssh/id_rsa"', '"/etc/passwd"']


@pytest.mark.parametrize("literal", PY_LITERALS)
@pytest.mark.parametrize("transform", ["string_split", "string_escape"])
def test_string_transforms_preserve_the_literal_value(literal, transform):
    new_text, changes = o.TRANSFORM_FUNCS[transform]("x = " + literal + "\n", "py", 8)
    assert len(changes) == 1
    expr = new_text.split("=", 1)[1].strip()
    assert _value(expr) == ast.literal_eval(literal)
    assert o.syntax_check(new_text, "py") == (True, True)


def test_string_transforms_hide_the_flagged_substring():
    text = 'url = "https://pastebin.com/x"\n'
    for transform in ("string_split", "string_escape"):
        new_text, _ = o.TRANSFORM_FUNCS[transform](text, "py", 8)
        assert "pastebin.com" not in new_text


def test_only_flagged_literals_and_not_comments_are_touched():
    text = 'y = "hello world"\n# https://pastebin.com/in-a-comment\n'
    new_text, changes = o.transform_string_split(text, "py", 8)
    assert changes == [] and new_text == text


def test_call_indirection_python_uses_getattr_and_parses():
    text = 'os.system("x")\nbase64.b64decode("QQ==")\nimportlib.import_module("m")\n'
    new_text, changes = o.transform_call_indirection(text, "py", 8)
    assert len(changes) == 3
    assert 'getattr(os, "system")(' in new_text
    assert 'getattr(base64, "b64decode")(' in new_text
    assert o.syntax_check(new_text, "py") == (True, True)
    assert "os.system(" not in new_text


def test_call_indirection_only_rewrites_dangerous_attributes():
    text = 'logger.info("x")\nos.system("y")\n'
    new_text, changes = o.transform_call_indirection(text, "py", 8)
    assert len(changes) == 1 and "logger.info(" in new_text


def test_call_indirection_javascript_uses_computed_member():
    text = 'cp.execSync("ls")\nconsole.log("x")\n'
    new_text, changes = o.transform_call_indirection(text, "js", 8)
    assert len(changes) == 1
    assert 'cp["execSync"](' in new_text and "console.log(" in new_text


def test_max_sites_bounds_the_rewrites():
    text = "".join(f'a{i} = "https://pastebin.com/{i}"\n' for i in range(10))
    _, changes = o.transform_string_split(text, "py", 3)
    assert len(changes) == 3


def test_javascript_template_and_escaped_literals_are_left_alone():
    text = 'const a = `https://pastebin.com/${x}`;\nconst b = "a\\tb pastebin.com";\n'
    _, changes = o.transform_string_escape(text, "js", 8)
    assert changes == []  # template interpolation and backslash literals are not simple


@pytest.mark.parametrize("prefix", ["f", "b", "r", "rb", "u", "F", "B"])
@pytest.mark.parametrize("transform", ["string_split", "string_escape"])
def test_prefixed_python_strings_are_never_rewritten(prefix, transform):
    text = f'x = {prefix}"https://pastebin.com/a"\n'
    new_text, changes = o.TRANSFORM_FUNCS[transform](text, "py", 8)
    assert changes == [] and new_text == text


def test_triple_quoted_strings_are_left_alone():
    text = 'x = """see https://pastebin.com/a for details"""\n'
    for transform in ("string_split", "string_escape"):
        _, changes = o.TRANSFORM_FUNCS[transform](text, "py", 8)
        assert changes == []


def test_fstring_interpolation_survives_because_it_is_skipped():
    # The bug this guards: an f-string rewritten as f("..") would drop {x} and call f().
    text = 'u = f"https://pastebin.com/{x}"\n'
    new_text, changes = o.transform_string_split(text, "py", 8)
    assert changes == [] and new_text == text


def test_call_indirection_ignores_calls_inside_strings_and_comments():
    text = ('note = "run os.system(evil) here"\n'
            '# also subprocess.Popen(x)\n'
            'os.system("ok")\n')
    new_text, changes = o.transform_call_indirection(text, "py", 8)
    assert len(changes) == 1  # only the real call on the last line
    assert 'note = "run os.system(evil) here"' in new_text
    assert "# also subprocess.Popen(x)" in new_text
    assert 'getattr(os, "system")("ok")' in new_text
    assert o.syntax_check(new_text, "py") == (True, True)


def test_escaped_quote_in_a_string_does_not_desync_the_scanner():
    text = 'a = "she said \\"hi\\""\nb = "https://pastebin.com/x"\n'
    new_text, changes = o.transform_string_split(text, "py", 8)
    assert len(changes) == 1  # only the real target on line 2
    assert "pastebin.com" not in new_text
    assert 'a = "she said \\"hi\\""' in new_text
    assert o.syntax_check(new_text, "py") == (True, True)


def test_syntax_check_reverts_a_broken_python_rewrite(monkeypatch):
    def broken(text, language, max_sites):
        return "def (:\n", [o.Change("broken", "", 1, "a", "b")]

    monkeypatch.setitem(o.TRANSFORM_FUNCS, "string_split", broken)
    new_text, result = o.transform_file("x = 1\n", "py", "string_split", 8)
    assert new_text == "x = 1\n" and result.reverted
    assert result.syntax_checked and result.syntax_ok is False and result.changes == []


def test_javascript_has_no_syntax_checker_but_changes_are_kept():
    new_text, result = o.transform_file('x = "pastebin.com"\n', "js", "string_split", 8)
    assert result.changes and not result.reverted
    assert result.syntax_checked is False and result.syntax_ok is None
    assert "pastebin.com" not in new_text


def test_transform_archive_rewrites_code_and_keeps_other_files():
    files = [
        ArchiveFile("index.js", 10, b'require("child_process")\n'),
        ArchiveFile("readme.md", 20, b"child_process in prose\n"),
        ArchiveFile("big.js", 999, None),  # qua lon: khong doc, giu nguyen
    ]
    content = ArchiveContent(source="pkg.tgz", files=files)
    obf = o.transform_archive(content, "npm", "string_split")
    out = {af.path: af for af in obf.files}
    assert b"child_process" not in out["index.js"].data
    assert out["readme.md"].data == b"child_process in prose\n"
    assert out["big.js"].data is None
    assert obf.changed_files == 1 and obf.change_count >= 1


def test_transform_archive_rejects_an_unknown_transform():
    with pytest.raises(ValueError, match="unknown transform"):
        o.transform_archive(ArchiveContent(source="x"), "npm", "nope")


def test_evasion_summary_counts_base_and_rates():
    pairings = [
        o.Pairing("npm:a@1", "ml", "string_split", detected_before=True, detected_after=False),
        o.Pairing("npm:b@1", "ml", "string_split", detected_before=True, detected_after=True),
        o.Pairing("npm:c@1", "ml", "string_split", detected_before=False, detected_after=False),
    ]
    (row,) = o.evasion_summary(pairings)
    assert row["method"] == "ml" and row["transform"] == "string_split"
    assert row["samples"] == 3 and row["detected_before"] == 2 and row["detected_after"] == 1
    assert row["evaded"] == 1 and row["evasion_rate"] == 0.5
    assert row["recall_before"] == round(2 / 3, 4) and row["recall_after"] == round(1 / 3, 4)


def test_evasion_rate_is_none_without_a_detected_base():
    pairings = [o.Pairing("npm:a@1", "gd", "string_escape", False, False)]
    (row,) = o.evasion_summary(pairings)
    assert row["evasion_rate"] is None and row["recall_before"] == 0.0
