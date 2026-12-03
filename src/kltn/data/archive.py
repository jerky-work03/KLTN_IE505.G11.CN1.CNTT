"""Safe static archive reader; never imports or executes package code.

Doc noi dung goi (npm .tgz, PyPI sdist/wheel, ZIP co mat khau cua Datadog) hoan toan
trong bo nho: khong giai nen ra dia, khong cai dat, khong chay bat ky file nao.

Cac lop bao ve:
  - bo qua duong dan nguy hiem (tuyet doi, co "..", o dia Windows)
  - bo qua symlink, hardlink, file thiet bi
  - gioi han so file, kich thuoc moi file, tong dung luong doc, ti le nen (zip bomb)
  - mo archive long nhau toi da ``max_depth`` cap (ZIP Datadog -> .tgz/.whl ben trong)
  - bo file ``package_info-*.json`` cua Datadog (chua thong tin nguon/nhan, gay ro ri nhan)
  - bo cac thu muc boc ngoai chung (``package/``, ``<ten>-<phien-ban>/``, thu muc co ngay
    cua Datadog) de duong dan khong lo ten mau hay ngay phat hien
"""

from __future__ import annotations

import io
import re
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

DATASET_PASSWORD = b"infected"
NESTED_SUFFIXES = (".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar", ".whl", ".zip", ".egg")
DATASET_METADATA = re.compile(r"(^|/)package_info-[^/]*\.json$")


@dataclass(frozen=True)
class Limits:
    """Gioi han an toan khi doc mot archive."""

    max_file_bytes: int = 16 * 1024 * 1024  # file lon hon: chi ghi kich thuoc, khong doc noi dung
    max_total_bytes: int = 200 * 1024 * 1024  # tong so byte da doc cho ca goi
    max_files: int = 5000
    max_depth: int = 2  # so cap archive long nhau duoc mo
    max_ratio: float = 200.0  # ti le giai nen/nen toi da cua mot file trong ZIP


@dataclass
class ArchiveFile:
    path: str  # duong dan tuong doi tinh tu thu muc goc cua goi
    size: int
    data: bytes | None  # None neu file qua lon nen khong doc

    def text(self) -> str | None:
        """Noi dung dang van ban (None neu khong doc hoac la file nhi phan)."""
        if self.data is None or b"\x00" in self.data[:8192]:
            return None
        return self.data.decode("utf-8", errors="replace")


@dataclass
class ArchiveContent:
    source: str  # chi ten file archive, khong co duong dan chua nhan
    files: list[ArchiveFile] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (duong dan, ly do)
    formats: list[str] = field(default_factory=list)  # vi du ["zip", "tar.gz"]
    truncated: bool = False  # True neu dung som vi vuot gioi han
    error: str = ""

    def get(self, path: str) -> ArchiveFile | None:
        for f in self.files:
            if f.path == path:
                return f
        return None


class _Budget:
    def __init__(self, limits: Limits):
        self.limits = limits
        self.bytes = 0
        self.files = 0


def safe_path(raw: str) -> str | None:
    """Chuan hoa duong dan trong archive; tra None neu nguy hiem."""
    p = raw.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    if not p or p.startswith("/") or re.match(r"^[A-Za-z]:", p):
        return None
    parts = [x for x in p.split("/") if x not in ("", ".")]
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


def detect_format(data: bytes, name: str = "") -> str | None:
    """Nhan dien dinh dang bang chu ky dau file (khong tin vao duoi file)."""
    if data[:4] == b"PK\x03\x04" or data[:4] == b"PK\x05\x06":
        return "zip"
    if data[:2] == b"\x1f\x8b":
        return "tar.gz"
    if data[:3] == b"BZh":
        return "tar.bz2"
    if data[:6] == b"\xfd7zXZ\x00":
        return "tar.xz"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    return None


def _members_zip(data: bytes, password: bytes, budget: _Budget, out: ArchiveContent):
    zf = zipfile.ZipFile(io.BytesIO(data))
    for info in zf.infolist():
        if info.is_dir():
            continue
        mode = (info.external_attr >> 16) & 0o170000
        if mode == 0o120000:
            out.skipped.append((info.filename, "link"))
            continue
        ratio = info.file_size / max(info.compress_size, 1)
        if info.file_size > 1024 * 1024 and ratio > budget.limits.max_ratio:
            out.skipped.append((info.filename, "suspicious_compression_ratio"))
            continue

        def reader(n, info=info):
            pwd = password if info.flag_bits & 0x1 else None
            with zf.open(info, pwd=pwd) as fh:
                return fh.read(n)

        yield info.filename, info.file_size, reader


def _members_tar(data: bytes, budget: _Budget, out: ArchiveContent):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        for m in tf:
            if m.isdir():
                continue
            if m.issym() or m.islnk():
                out.skipped.append((m.name, "link"))
                continue
            if not m.isreg():
                out.skipped.append((m.name, "special_file"))
                continue

            def reader(n, m=m):
                fh = tf.extractfile(m)  # doc vao bo nho, khong ghi ra dia
                return fh.read(n) if fh else b""

            yield m.name, m.size, reader


def _read_level(data: bytes, fmt: str, depth: int, password: bytes, budget: _Budget,
                out: ArchiveContent, prefix: str = "") -> None:
    out.formats.append(fmt)
    members = (_members_zip(data, password, budget, out) if fmt == "zip"
               else _members_tar(data, budget, out))
    level: list[ArchiveFile] = []
    limits = budget.limits
    for raw, size, reader in members:
        path = safe_path(raw)
        if path is None:
            out.skipped.append((raw, "unsafe_path"))
            continue
        if DATASET_METADATA.search(path):
            out.skipped.append((path, "dataset_metadata"))
            continue
        if budget.files >= limits.max_files:
            out.truncated = True
            break
        budget.files += 1
        nested = path.lower().endswith(NESTED_SUFFIXES) and depth < limits.max_depth
        cap = limits.max_total_bytes if nested else limits.max_file_bytes
        if size > cap or budget.bytes + size > limits.max_total_bytes:
            level.append(ArchiveFile(path, size, None))
            if budget.bytes + size > limits.max_total_bytes:
                out.truncated = True
            continue
        content = reader(size + 1)
        budget.bytes += len(content)
        level.append(ArchiveFile(path, size, content[:size]))

    # Mot cap chi gom dung 1 archive (ZIP Datadog boc .tgz/.whl) -> mo tiep cap trong
    if len(level) == 1 and level[0].data is not None and depth < limits.max_depth:
        inner_fmt = detect_format(level[0].data, level[0].path)
        if inner_fmt:
            budget.files -= 1
            _read_level(level[0].data, inner_fmt, depth + 1, password, budget, out)
            return
    out.files.extend(level)


def strip_wrappers(files: list[ArchiveFile], max_levels: int = 8) -> None:
    """Bo cac thu muc boc ngoai ma moi file deu chung (package/, ten-phien-ban/, ...).

    ZIP npm cua Datadog co dang tmp/tmpXXXX/<ten-goi>/package/... (4 lop). Dung lai ngay khi
    thu muc goc co file (vi du package.json, setup.py).
    """
    for _ in range(max_levels):
        if not files or any("/" not in f.path for f in files):
            return
        first = {f.path.split("/", 1)[0] for f in files}
        if len(first) != 1:
            return
        for f in files:
            f.path = f.path.split("/", 1)[1]


def read_archive_bytes(data: bytes, name: str = "", limits: Limits | None = None,
                       password: bytes = DATASET_PASSWORD) -> ArchiveContent:
    out = ArchiveContent(source=Path(name).name)
    budget = _Budget(limits or Limits())
    fmt = detect_format(data, name)
    if fmt is None:
        out.error = "unsupported_format"
        return out
    try:
        _read_level(data, fmt, 1, password, budget, out)
    except (zipfile.BadZipFile, tarfile.TarError, RuntimeError, OSError, EOFError) as e:
        out.error = f"{type(e).__name__}: {e}"
    strip_wrappers(out.files)
    return out


def read_archive(path: str | Path, limits: Limits | None = None,
                 password: bytes = DATASET_PASSWORD) -> ArchiveContent:
    """Doc mot archive tu dia vao bo nho va tra ve danh sach file da chuan hoa."""
    p = Path(path)
    lim = limits or Limits()
    if p.stat().st_size > lim.max_total_bytes:
        return ArchiveContent(source=p.name, error="archive_too_large", truncated=True)
    return read_archive_bytes(p.read_bytes(), p.name, lim, password)
