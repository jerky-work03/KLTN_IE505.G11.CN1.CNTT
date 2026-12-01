"""Chay thu bo doc archive an toan tren toan bo du lieu that (chi doc, khong giai nen).

  python scripts/check_archives.py <thu-muc-1> [<thu-muc-2> ...]

In thong ke: dinh dang, so file trung binh, loi, so goi bi cat ngan, ly do bo qua file.
"""

from __future__ import annotations

import collections
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kltn.data.archive import read_archive  # noqa: E402

PATTERNS = ("*.zip", "*.tgz", "*.tar.gz", "*.whl", "*.tar.bz2")


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    archives = sorted({p for d in argv for pat in PATTERNS for p in Path(d).expanduser().rglob(pat)})
    print(f"Tim thay {len(archives)} archive")
    formats, skipped = collections.Counter(), collections.Counter()
    errors, truncated, n_files, no_files = [], 0, 0, []
    for i, path in enumerate(archives, 1):
        out = read_archive(path)
        formats[" > ".join(out.formats) or "-"] += 1
        skipped.update(reason for _, reason in out.skipped)
        n_files += len(out.files)
        truncated += out.truncated
        if out.error:
            errors.append((path.name, out.error))
        elif not out.files:
            no_files.append(path.name)
        if i % 500 == 0:
            print(f"  da doc {i}/{len(archives)}")
    print("\n=== Ket qua ===")
    print(f"Dinh dang: {dict(formats)}")
    print(f"So file trung binh moi goi: {n_files / max(len(archives), 1):.1f}")
    print(f"Ly do bo qua file: {dict(skipped)}")
    print(f"Goi bi cat ngan vi vuot gioi han: {truncated}")
    print(f"Goi khong doc duoc file nao: {len(no_files)} {no_files[:5]}")
    print(f"Loi: {len(errors)}")
    for name, err in errors[:10]:
        print(f"  {name}: {err}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
