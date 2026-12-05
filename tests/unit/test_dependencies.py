import json

import pytest

from kltn.cli import main


def test_package_lock_reports_registry_entries_and_unsupported_sources(tmp_path, capsys):
    lockfile = tmp_path / "package-lock.json"
    packages = {
        "": {"name": "project", "version": "1.0.0"},
        "node_modules/z-example": {
            "version": "1.2.3",
            "resolved": "https://registry.npmjs.org/z-example/-/z-example-1.2.3.tgz",
            "integrity": "sha512-example",
        },
        "node_modules/z-example/node_modules/@scope/example": {
            "version": "2.0.0-beta.1+rev",
            "resolved": "https://registry.npmjs.org/@scope/example/-/example-2.0.0-beta.1+rev.tgz",
        },
        "node_modules/link": {"resolved": "packages/member", "link": True},
        "packages/member": {"name": "member", "version": "1.0.0"},
        "node_modules/local": {"version": "1.0.0", "resolved": "file:../example"},
        "node_modules/git": {"version": "1.0.0", "resolved": "git+https://example.invalid/repo"},
        "node_modules/no-archive": {"version": "1.0.0"},
        "node_modules/range": {
            "version": "^1.0.0",
            "resolved": "https://registry.npmjs.org/range/-/range-1.0.0.tgz",
        },
        "node_modules/bad-shape": [],
        "node_modules/wrong-archive": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/elsewhere/-/elsewhere-1.0.0.tgz",
        },
        "node_modules/other-registry": {
            "version": "1.0.0",
            "resolved": "https://registry.example.invalid/other-registry/-/other-registry-1.0.0.tgz",
        },
        "node_modules/alias": {
            "name": "z-example",
            "version": "1.2.3",
            "resolved": "https://registry.npmjs.org/z-example/-/z-example-1.2.3.tgz",
        },
    }
    lockfile.write_text(json.dumps({"lockfileVersion": 3, "packages": packages}), encoding="utf-8")

    assert main(["parse-dependencies", str(lockfile)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["format"] == "package-lock.json"
    assert report["status"] == "parsed"
    dependencies = report["dependencies"]
    assert [entry["path"] for entry in dependencies] == sorted(packages.keys() - {""})
    entries = {entry["path"]: entry for entry in dependencies}
    assert entries["node_modules/z-example"] == {
        "ecosystem": "npm",
        "path": "node_modules/z-example",
        "package": "z-example",
        "version": "1.2.3",
        "resolved": packages["node_modules/z-example"]["resolved"],
        "integrity": "sha512-example",
        "status": "parsed",
    }
    scoped = entries["node_modules/z-example/node_modules/@scope/example"]
    assert scoped["package"] == "@scope/example"
    assert scoped["status"] == "parsed"
    assert entries["node_modules/alias"]["package"] == "z-example"
    assert entries["node_modules/alias"]["status"] == "parsed"
    assert {
        entry["path"]
        for entry in dependencies
        if entry["status"] == "unsupported" and entry["reason"]
    } == packages.keys() - {
        "",
        "node_modules/z-example",
        "node_modules/z-example/node_modules/@scope/example",
        "node_modules/alias",
    }


def test_requirements_preserves_unsupported_lines_and_keeps_exact_pins(tmp_path, capsys):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(
        "# example\n\n"
        "one==1.2.3\n"
        "Example_Package == 1!2.3rc1.post2.dev3+build.1  # comment\n"
        "range>=1\n"
        "wildcard==1.*\n"
        "extras[dev]==1\n"
        "marked==1; python_version > '3.10'\n"
        "anything===1\n"
        "bad==banana\n"
        "git+https://example.invalid/repo#egg=example\n"
        "./local\n"
        "-r other.txt\n"
        "hashes==1 \\\n"
        "  --hash=sha256:abcd\n"
        "not-a-new-pin==1 \\\n"
        "still-a-continuation==1\n"
        "next==1\n",
        encoding="utf-8-sig",
    )

    assert main(["parse-dependencies", str(requirements)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["format"] == "requirements.txt"
    assert report["status"] == "parsed"
    dependencies = report["dependencies"]
    assert [entry["line"] for entry in dependencies] == [*range(3, 15), 16, 18]
    assert dependencies[0] == {
        "ecosystem": "pypi",
        "line": 3,
        "package": "one",
        "version": "1.2.3",
        "status": "parsed",
    }
    assert dependencies[1]["package"] == "Example_Package"
    assert dependencies[1]["version"] == "1!2.3rc1.post2.dev3+build.1"
    assert dependencies[-1]["package"] == "next"
    assert all(entry["status"] == "unsupported" and entry["reason"] for entry in dependencies[2:-1])
    assert dependencies[7]["declaration"] == "bad==banana"
    assert dependencies[8]["declaration"] == "git+https://example.invalid/repo#egg=example"
    assert dependencies[-2]["declaration"] == "not-a-new-pin==1 \\\nstill-a-continuation==1"


@pytest.mark.parametrize(
    ("filename", "source", "status"),
    [
        ("package-lock.json", b'{"lockfileVersion": 2, "packages": {}}', "unsupported"),
        ("package-lock.json", b'{"lockfileVersion": 3.0, "packages": {}}', "error"),
        ("package-lock.json", b'{"lockfileVersion": 3, "packages": []}', "error"),
        ("package-lock.json", b"{broken", "error"),
        ("package-lock.json", b'{"lockfileVersion":3,"packages":{},"packages":{}}', "error"),
        ("package-lock.json", b"[]", "error"),
        ("requirements.txt", b"\xff", "error"),
        ("requirements.txt", None, "error"),
        ("unknown.txt", b"name==1.0", "unsupported"),
    ],
)
def test_invalid_files_report_status_in_json(tmp_path, capsys, filename, source, status):
    path = tmp_path / filename
    if source is not None:
        path.write_bytes(source)

    assert main(["parse-dependencies", str(path)]) != 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == status
    assert result["reason"]
    assert result["dependencies"] == []


def test_version_option_is_preserved(capsys):
    with pytest.raises(SystemExit) as outcome:
        main(["--version"])
    assert outcome.value.code == 0
    assert capsys.readouterr().out.strip() == "kltn 0.1.0"
