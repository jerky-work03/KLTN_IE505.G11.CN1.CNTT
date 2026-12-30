"""Kiem tra script tinh ket qua doc tay 39 goi (phieu gia, khong phai phieu that)."""

import csv
import importlib.util
import json
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("score", _ROOT / "scripts/score_label_audit.py")
score = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(score)

GOOD, ODD, BAD = score.VERDICTS
_NS = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


def _recheck():
    with (_ROOT / "data/manifests/benign_audit_recheck_39.csv").open(encoding="utf-8") as source:
        return list(csv.DictReader(source))


def _numbers(group):
    return [int(r["number"]) for r in _recheck() if r["group"] == group]


def _form(path, verdicts=None, junk=(), blank=()):
    """A form as the real one is laid out: a guide sheet first, then the marks."""
    rows = [["Số", "Gói", "Phiên bản", "Hệ sinh thái", "Xem mã", "Kết luận", "Đã đọc", "Gói rác",
             "Căn cứ", "Ghi chú"]]
    for r in _recheck():
        n = int(r["number"])
        rows.append([r["number"], r["package"], r["version"], r["ecosystem"], "Mở mã",
                     (verdicts or {}).get(n, GOOD), "Trọn mã", "Có" if n in junk else "Không",
                     "" if n in blank else "index.js:1", ""])
    strings = sorted({cell for row in rows for cell in row})
    cells = "".join(
        f'<row r="{i}">' + "".join(f'<c r="{"ABCDEFGHIJ"[j]}{i}" t="s"><v>{strings.index(c)}</v></c>'
                                   for j, c in enumerate(row) if c) + "</row>"
        for i, row in enumerate(rows, 1))
    with zipfile.ZipFile(path, "w") as book:
        book.writestr("xl/workbook.xml", f'<workbook {_NS} xmlns:r="{_REL}"><sheets>'
                      '<sheet name="Hướng dẫn" sheetId="1" r:id="rId1"/>'
                      '<sheet name="Chấm" sheetId="2" r:id="rId2"/></sheets></workbook>')
        book.writestr("xl/_rels/workbook.xml.rels", "<Relationships>"
                      '<Relationship Id="rId1" Target="worksheets/sheet1.xml"/>'
                      '<Relationship Id="rId2" Target="/xl/worksheets/sheet2.xml"/></Relationships>')
        book.writestr("xl/sharedStrings.xml", f"<sst {_NS}>" + "".join(
            f"<si><t>{escape(s)}</t></si>" for s in strings) + "</sst>")
        book.writestr("xl/worksheets/sheet2.xml",
                      f"<worksheet {_NS}><sheetData>{cells}</sheetData></worksheet>")
    return path


def _run(tmp_path, *extra):
    return score.main(["--hieu", str(tmp_path / "h.xlsx"), "--nhu", str(tmp_path / "n.xlsx"),
                       "--out", str(tmp_path / "out.json"), *extra])


def _agreed(tmp_path, rows):
    path = tmp_path / "agreed.csv"
    path.write_text("number,verdict,reason\n" + "".join(f"{n},{v},{r}\n" for n, v, r in rows),
                    encoding="utf-8")
    return ["--agreed", str(path), "--exclusions-out", str(tmp_path / "excluded.csv")]


def test_all_benign_has_no_kappa_and_gives_the_limit_fixed_in_the_rules(tmp_path):
    _form(tmp_path / "h.xlsx")
    _form(tmp_path / "n.xlsx")
    assert _run(tmp_path, *_agreed(tmp_path, [])) == 0
    result = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert result["agreement"]["all"]["agree"] == 39
    assert result["agreement"]["all"]["cohen_kappa"] is None
    assert result["final"]["random"]["upper_95_one_sided"] == {
        "mislabelled": 9, "of": 111, "fraction": 0.0811}
    assert result["excluded"] == [] and not result["read_the_other_81"]
    assert (tmp_path / "excluded.csv").read_text(encoding="utf-8") == "sample_id,reason\n"


def test_disagreements_are_listed_then_settled(tmp_path, capsys):
    a, b = _numbers("disputed")[:2]
    c = _numbers("random")[0]
    _form(tmp_path / "h.xlsx", {a: BAD, b: ODD}, junk=(c,))
    _form(tmp_path / "n.xlsx", {a: BAD}, junk=(c,))
    assert _run(tmp_path) == 0
    result = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    disputed = result["agreement"]["disputed"]
    assert (disputed["packages"], disputed["agree"]) == (9, 8)
    # expected = (7*8 + 1*0 + 1*1) / 81; observed = 8/9
    assert disputed["cohen_kappa"] == pytest.approx((8 / 9 - 57 / 81) / (1 - 57 / 81), abs=1e-4)
    assert result["agreement"]["random"]["junk_both"] == 1
    assert score.to_discuss(*(score.read_form(tmp_path / f, _recheck())
                              for f in ("h.xlsx", "n.xlsx"))) == sorted((a, b))
    assert "final" not in result and "thong nhat" in capsys.readouterr().out

    assert _run(tmp_path, *_agreed(tmp_path, [(a, BAD, "gui bien moi truong ra ngoai"),
                                              (b, ODD, "khong doc duoc tep nhi phan")])) == 0
    result = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    name = next(r["sample_id"] for r in _recheck() if int(r["number"]) == a)
    assert result["excluded"] == [{"sample_id": name, "reason": "gui bien moi truong ra ngoai"}]
    assert result["final"]["disputed"][ODD] == 1 and not result["read_the_other_81"]


def test_malicious_package_in_the_random_part_triggers_the_full_read(tmp_path, capsys):
    n = _numbers("random")[0]
    for name in ("h.xlsx", "n.xlsx"):
        _form(tmp_path / name, {n: BAD})
    assert _run(tmp_path, *_agreed(tmp_path, [(n, BAD, "ly do")])) == 0
    assert "81" in capsys.readouterr().out.splitlines()[-2]


def test_wrong_or_unfinished_input_is_refused(tmp_path, capsys):
    a, b = _numbers("disputed")[:2]
    _form(tmp_path / "h.xlsx", {a: BAD})
    _form(tmp_path / "n.xlsx", blank=(b,))
    assert _run(tmp_path) == 2
    assert f"goi so {b}" in capsys.readouterr().err
    _form(tmp_path / "n.xlsx")
    for rows in ([], [(b, BAD, "x")], [(a, BAD, "")], [(a, "doc", "x")]):
        assert _run(tmp_path, *_agreed(tmp_path, rows)) == 2
    assert not (tmp_path / "excluded.csv").exists()


def test_upper_bound_matches_the_definition():
    assert score.upper_bound(0, 111, 111) == 0
    assert score.upper_bound(1, 30, 111) > score.upper_bound(0, 30, 111) == 9
