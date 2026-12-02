"""Kiem tra bo doc archive an toan (chi dung du lieu gia tao trong bo nho)."""

import io
import shutil
import subprocess
import tarfile
import zipfile

import pytest

from kltn.data.archive import Limits, read_archive, read_archive_bytes, safe_path


def make_tgz(files: dict[str, bytes], links: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tar.addfile(info)
    return buf.getvalue()


def make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_npm_tarball_strips_package_prefix():
    data = make_tgz({"package/package.json": b'{"name": "x"}', "package/index.js": b"1"})
    out = read_archive_bytes(data, "x-1.0.0.tgz")
    assert sorted(f.path for f in out.files) == ["index.js", "package.json"]
    assert out.formats == ["tar.gz"] and not out.error


def test_datadog_zip_drops_dataset_metadata_and_wrappers():
    data = make_zip({
        "2023-03-02-evil-v1.0/package_info-evil-1.0.json": b'{"label": "malicious"}',
        "2023-03-02-evil-v1.0/evil-1.0/setup.py": b"print(1)",
        "2023-03-02-evil-v1.0/evil-1.0/PKG-INFO": b"Name: evil",
    })
    out = read_archive_bytes(data, "2023-03-02-evil-v1.0.zip")
    assert sorted(f.path for f in out.files) == ["PKG-INFO", "setup.py"]
    assert ("2023-03-02-evil-v1.0/package_info-evil-1.0.json", "dataset_metadata") in out.skipped
    assert all("2023" not in f.path for f in out.files)


def test_zip_wrapping_single_tarball_is_opened():
    inner = make_tgz({"package/package.json": b"{}", "package/lib/a.js": b"eval(x)"})
    out = read_archive_bytes(make_zip({"pkg-1.0.0.tgz": inner}), "s.zip")
    assert out.formats == ["zip", "tar.gz"]
    assert out.get("lib/a.js").text() == "eval(x)"


def test_unsafe_paths_and_links_are_skipped():
    data = make_tgz({"package/a.js": b"1", "../evil.js": b"2", "/etc/passwd": b"3"},
                    links={"package/link": "/etc/shadow"})
    out = read_archive_bytes(data, "x.tgz")
    assert [f.path for f in out.files] == ["a.js"]
    reasons = dict(out.skipped)
    assert reasons["../evil.js"] == "unsafe_path"
    assert reasons["/etc/passwd"] == "unsafe_path"
    assert reasons["package/link"] == "link"


def test_size_and_count_limits():
    data = make_tgz({"package/big.js": b"x" * 100, "package/s.js": b"y", "package/t.js": b"z"})
    out = read_archive_bytes(data, "x.tgz", Limits(max_file_bytes=10))
    assert out.get("big.js").data is None and out.get("big.js").size == 100
    assert out.get("s.js").data == b"y"
    out = read_archive_bytes(data, "x.tgz", Limits(max_files=2))
    assert out.truncated and len(out.files) == 2


def test_safe_path_rules():
    assert safe_path("./a/b.js") == "a/b.js"
    assert safe_path("a\\b.py") == "a/b.py"
    assert safe_path("a/../../b") is None
    assert safe_path("C:/x") is None


def test_unknown_format_reports_error():
    assert read_archive_bytes(b"not an archive", "x.bin").error == "unsupported_format"


@pytest.mark.skipif(shutil.which("zip") is None, reason="can lenh zip de tao ZIP co mat khau")
def test_password_protected_zip_and_no_files_written(tmp_path):
    src = tmp_path / "src"
    (src / "2024-01-01-p-v1").mkdir(parents=True)
    (src / "2024-01-01-p-v1" / "index.js").write_bytes(b"require('child_process')")
    archive = tmp_path / "p.zip"
    subprocess.run(["zip", "-qr", "-P", "infected", str(archive), "2024-01-01-p-v1"],
                   cwd=src, check=True)
    before = sorted(p.name for p in tmp_path.rglob("*"))
    out = read_archive(archive)
    assert out.get("index.js").text() == "require('child_process')"
    assert sorted(p.name for p in tmp_path.rglob("*")) == before  # khong giai nen ra dia


def test_datadog_npm_zip_with_four_wrapper_levels():
    data = make_zip({
        "tmp/tmpabc123/evil/package_info-evil-1.0.json": b"{}",
        "tmp/tmpabc123/evil/package/package.json": b'{"scripts": {"preinstall": "node a.js"}}',
        "tmp/tmpabc123/evil/package/a.js": b"1",
    })
    out = read_archive_bytes(data, "2025-11-24-evil-v1.0.zip")
    assert sorted(f.path for f in out.files) == ["a.js", "package.json"]
