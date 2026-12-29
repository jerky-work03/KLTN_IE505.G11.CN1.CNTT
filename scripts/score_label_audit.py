"""Tinh ket qua luot doc tay 39 goi (docs/benign-label-audit.md).

Buoc 1, khi ca hai phieu da xong (chi so sanh, chua ket luan):
    PYTHONPATH=src python scripts/score_label_audit.py --hieu <phieu.xlsx> --nhu <phieu.xlsx>
Buoc 2, sau khi hai nguoi doc lai cac goi cham khac nhau:
    ... --agreed <thong_nhat.csv> --exclusions-out data/manifests/label_exclusions.csv

- thong_nhat.csv co cot number,verdict,reason; number la so trong phieu 39 goi, verdict la "Lành tính",
  "Nghi ngờ" hoac "Độc hại". File phai co moi goi cham khac nhau va moi goi ca hai cham doc hai.
- label_exclusions.csv chi gom goi duoc thong nhat la doc hai. Dua file nay cho --exclude cua
  group_tables.py va run_llm.py report.
- Phieu cham khong dua len Git. Script chi in ten goi va ket luan, khong in can cu.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import unicodedata
import zipfile
from collections import Counter
from math import comb
from pathlib import Path
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
BENIGN, SUSPICIOUS, MALICIOUS = VERDICTS = ("Lành tính", "Nghi ngờ", "Độc hại")
READ, YES_NO = ("Trọn mã", "Các điểm cần xem"), ("Có", "Không")
SHEET = "Chấm"
COLUMNS = {"A": "number", "B": "package", "C": "version", "F": "verdict", "G": "read", "H": "junk",
           "I": "evidence"}
# The random part was drawn from the packages that both first-round forms marked benign.
RANDOM_POPULATION = 111
_MAIN = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_REL = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"


def _text(node) -> str:
    return "".join(t.text or "" for t in node.iter(f"{_MAIN}t"))


def read_sheet(path: Path, name: str = SHEET) -> list[dict[str, str]]:
    """Rows of one worksheet as ``{column letter: text}`` (standard library only)."""
    with zipfile.ZipFile(path) as book:
        def xml(member: str):
            return ElementTree.fromstring(book.read(member))

        shared = ([_text(item) for item in xml("xl/sharedStrings.xml")]
                  if "xl/sharedStrings.xml" in book.namelist() else [])
        ids = {s.get("name"): s.get(_REL) for s in xml("xl/workbook.xml").iter(f"{_MAIN}sheet")}
        if name not in ids:
            raise ValueError(f"{path.name}: khong co trang {name!r}")
        target = next(r.get("Target") for r in xml("xl/_rels/workbook.xml.rels")
                      if r.get("Id") == ids[name])
        member = target.lstrip("/") if target.startswith("/") else f"xl/{target}"
        rows = []
        for row in xml(member).iter(f"{_MAIN}row"):
            cells = {}
            for cell in row.iter(f"{_MAIN}c"):
                value = cell.find(f"{_MAIN}v")
                if cell.get("t") == "inlineStr":
                    text = _text(cell)
                elif value is None:
                    continue
                else:
                    text = shared[int(value.text)] if cell.get("t") == "s" else value.text or ""
                cells[re.match("[A-Z]+", cell.get("r")).group()] = (
                    unicodedata.normalize("NFC", text).strip())
            rows.append(cells)
    return rows


def read_form(path: Path, recheck: list[dict]) -> dict[int, dict]:
    """The filled form by package number. Stops when it is incomplete or lists other packages."""
    rows = [{name: cells.get(column, "") for column, name in COLUMNS.items()}
            for cells in read_sheet(path)[1:] if cells.get("A")]
    listed = [(r["number"], r["package"], r["version"]) for r in rows]
    if listed != [(r["number"], r["package"], r["version"]) for r in recheck]:
        raise ValueError(f"{path.name}: danh sach goi khong khop benign_audit_recheck_39.csv")
    allowed = {"verdict": VERDICTS, "read": READ, "junk": YES_NO}
    bad = [r["number"] for r in rows
           if not r["evidence"] or any(r[name] not in values for name, values in allowed.items())]
    if bad:
        raise ValueError(f"{path.name}: chua dien du hoac sai gia tri o goi so {', '.join(bad)}")
    return {int(r["number"]): r for r in rows}


def cohen_kappa(a: list[str], b: list[str]) -> float | None:
    """None when both raters gave every item one and the same mark: kappa is then undefined."""
    n, left, right = len(a), Counter(a), Counter(b)
    expected = sum(left[mark] * right[mark] for mark in left) / n**2
    if expected == 1:
        return None
    return (sum(x == y for x, y in zip(a, b, strict=True)) / n - expected) / (1 - expected)


def upper_bound(found: int, drawn: int, population: int, alpha: float = 0.05) -> int:
    """One-sided 95% limit of the mislabelled packages in the population (hypergeometric)."""
    def at_most_found(bad: int) -> float:
        return sum(comb(bad, i) * comb(population - bad, drawn - i)
                   for i in range(found + 1)) / comb(population, drawn)

    return max(bad for bad in range(found, population - drawn + found + 1)
               if at_most_found(bad) >= alpha)


def compare(recheck: list[dict], hieu: dict[int, dict], nhu: dict[int, dict]) -> dict:
    """Agreement on the separate marks (rule 1), for all packages and for each group."""
    result = {}
    for group in ("all", "disputed", "random"):
        numbers = [int(r["number"]) for r in recheck if group in ("all", r["group"])]
        a, b = ([form[n]["verdict"] for n in numbers] for form in (hieu, nhu))
        same = sum(x == y for x, y in zip(a, b, strict=True))
        kappa = cohen_kappa(a, b)
        result[group] = {
            "packages": len(numbers), "agree": same, "agree_frac": round(same / len(numbers), 4),
            "cohen_kappa": None if kappa is None else round(kappa, 4),
            "hieu": {v: a.count(v) for v in VERDICTS}, "nhu": {v: b.count(v) for v in VERDICTS},
            "junk_hieu": sum(hieu[n]["junk"] == "Có" for n in numbers),
            "junk_nhu": sum(nhu[n]["junk"] == "Có" for n in numbers),
            "junk_both": sum(hieu[n]["junk"] == nhu[n]["junk"] == "Có" for n in numbers),
        }
    return result


def to_discuss(hieu: dict[int, dict], nhu: dict[int, dict]) -> list[int]:
    """Packages the two readers must settle: different marks, or malicious in both forms."""
    return [n for n in hieu if hieu[n]["verdict"] != nhu[n]["verdict"]
            or hieu[n]["verdict"] == MALICIOUS]


def read_agreed(path: Path, needed: list[int]) -> dict[int, dict]:
    with path.open(encoding="utf-8-sig", newline="") as source:
        rows = [{k: unicodedata.normalize("NFC", v or "").strip() for k, v in r.items() if k}
                for r in csv.DictReader(source)]
    agreed = {int(r["number"]): r for r in rows}
    if len(agreed) != len(rows) or set(agreed) != set(needed):
        raise ValueError(f"{path.name}: can dung cac goi so {needed}, dang co {sorted(agreed)}")
    bad = [n for n, r in agreed.items() if r["verdict"] not in VERDICTS or not r["reason"]]
    if bad:
        raise ValueError(f"{path.name}: thieu ly do hoac sai ket luan o goi so {bad}")
    return agreed


def conclude(recheck: list[dict], hieu: dict[int, dict], agreed: dict[int, dict]) -> dict:
    """Final verdicts after the discussion (rules 2 to 4)."""
    final = {int(r["number"]): agreed.get(int(r["number"]), hieu[int(r["number"])])["verdict"]
             for r in recheck}
    groups = {}
    for group in ("disputed", "random"):
        marks = [final[int(r["number"])] for r in recheck if r["group"] == group]
        groups[group] = {"packages": len(marks), **{v: marks.count(v) for v in VERDICTS}}
    random = groups["random"]
    limit = upper_bound(random[MALICIOUS], random["packages"], RANDOM_POPULATION)
    random["upper_95_one_sided"] = {"mislabelled": limit, "of": RANDOM_POPULATION,
                                    "fraction": round(limit / RANDOM_POPULATION, 4)}
    return {"final": groups, "read_the_other_81": random[MALICIOUS] > 0,
            "excluded": [{"sample_id": r["sample_id"], "reason": agreed[int(r["number"])]["reason"]}
                         for r in recheck if final[int(r["number"])] == MALICIOUS]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--hieu", type=Path, required=True)
    parser.add_argument("--nhu", type=Path, required=True)
    parser.add_argument("--recheck", type=Path,
                        default=ROOT / "data/manifests/benign_audit_recheck_39.csv")
    parser.add_argument("--agreed", type=Path, help="CSV number,verdict,reason sau khi thong nhat")
    parser.add_argument("--exclusions-out", type=Path, help="CSV goi bi loai; can --agreed")
    parser.add_argument("--out", type=Path, help="ghi ket qua ra JSON")
    args = parser.parse_args(argv)
    if args.exclusions_out and not args.agreed:
        parser.error("--exclusions-out can --agreed")
    try:
        with args.recheck.open(encoding="utf-8", newline="") as source:
            recheck = list(csv.DictReader(source))
        hieu, nhu = read_form(args.hieu, recheck), read_form(args.nhu, recheck)
        result = {"agreement": compare(recheck, hieu, nhu)}
        discuss = to_discuss(hieu, nhu)
        if args.agreed:
            result |= conclude(recheck, hieu, read_agreed(args.agreed, discuss))
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        print(f"Dau vao sai: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(result, ensure_ascii=False, indent=2))
    if not args.agreed:
        print("Hai nguoi can doc lai va thong nhat:" if discuss else "Khong co goi nao can thong nhat.")
        for row in recheck:
            n = int(row["number"])
            if n in discuss:
                print(f"  {n}. {row['sample_id']}: Hieu {hieu[n]['verdict']}, Nhu {nhu[n]['verdict']}")
    elif result["read_the_other_81"]:
        print("Quy tac 3: co goi doc hai trong 30 goi ngau nhien, phai doc tay not 81 goi con lai.")
    if args.exclusions_out:
        with args.exclusions_out.open("w", encoding="utf-8", newline="") as target:
            writer = csv.DictWriter(target, ("sample_id", "reason"), lineterminator="\n")
            writer.writeheader()
            writer.writerows(result["excluded"])
        print(f"Da ghi {len(result['excluded'])} goi bi loai vao {args.exclusions_out}")
    if args.out:
        args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
