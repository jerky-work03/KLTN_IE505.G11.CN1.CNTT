import base64
import hashlib
import io
import json
import tarfile
import urllib.request

import pytest

from kltn import cli
from kltn import scan as scanning
from kltn.data.archive import Limits
from kltn.dependencies import fetch as fetching
from kltn.dependencies.fetch import FetchError, PackageFile, fetch_npm, fetch_pypi
from kltn.hybrid.pipeline import HybridConfig
from kltn.llm.client import TransportError, TransportResponse
from kltn.scan import format_text, llm_disabled, make_llm, scan

CONFIG = HybridConfig(0.094, "benign", "inconclusive", "route_to_llm")
SETTINGS = {
    "prompt": "zero_shot", "file_selector": "selector-v2", "model": "m", "max_output_tokens": 100,
    "selector": {"max_tokens": 12000, "max_file_tokens": 4000},
    "client": {"timeout_s": 1.0, "max_retries": 0, "max_cost_usd": 1.0, "min_interval_s": 4.5},
    "pricing": {"input_per_million": 1.0, "output_per_million": 1.0},
}
MALICIOUS = json.dumps({"verdict": "malicious", "summary": "s", "evidence": [
    {"path": "index.js", "line": 1, "description": "sends\x1b[2J secrets"}]})
BENIGN = json.dumps({"verdict": "benign", "summary": "s", "evidence": []})


def tgz(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, text in files.items():
            info = tarfile.TarInfo(f"package/{name}")
            info.size = len(text.encode())
            archive.addfile(info, io.BytesIO(text.encode()))
    return buffer.getvalue()


DATA = tgz({"package.json": '{"name": "a", "version": "1.0.0"}', "index.js": "eval(x)\n"})


def dep(name="a", ecosystem="npm", version="1.0.0", **extra):
    return {"ecosystem": ecosystem, "package": name, "version": version, "status": "parsed",
            **extra}


def package(data=DATA, **extra):
    return PackageFile("a-1.0.0.tgz", data, hashlib.sha256(data).hexdigest(), "registry", **extra)


def llm(answers, sleeps=None):
    answers = iter(answers)

    def transport(request, timeout):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return TransportResponse(answer, 1000, 10)

    return make_llm(SETTINGS, transport, sleep=(sleeps if sleeps is not None else []).append,
                    monotonic=lambda: 0.0)


def run(dependencies, score=0.5, ask=llm_disabled, file=None, **extra):
    return scan(dependencies, lambda features, ecosystem: score, ask, CONFIG, "r",
                get_file=lambda dependency: file or package(), **extra)


# --- download -------------------------------------------------------------------------------

def sri(data, algorithm="sha512"):
    return f"{algorithm}-" + base64.b64encode(hashlib.new(algorithm, data).digest()).decode()


def test_npm_file_must_match_the_lockfile_hash():
    urls = []
    get = lambda url, limit: urls.append(url) or DATA
    file = fetch_npm("@s/a", "1.0.0", sri(DATA), get)
    assert urls == ["https://registry.npmjs.org/@s/a/-/a-1.0.0.tgz"]
    assert (file.verified_by, file.sha256) == ("sha512", hashlib.sha256(DATA).hexdigest())
    with pytest.raises(FetchError, match="hash_mismatch"):
        fetch_npm("a", "1.0.0", sri(b"other"), get)
    with pytest.raises(FetchError, match="unsupported_integrity"):
        fetch_npm("a", "1.0.0", "md5-xx", get)


def test_weak_hash_does_not_replace_a_failing_strong_one():
    with pytest.raises(FetchError, match="hash_mismatch"):
        fetch_npm("a", "1.0.0", f"{sri(DATA, 'sha1')} {sri(b'other')}", lambda url, limit: DATA)


def test_npm_without_lockfile_hash_uses_the_registry_hash():
    meta = json.dumps({"dist": {"shasum": hashlib.sha1(DATA).hexdigest()}}).encode()
    answers = {"https://registry.npmjs.org/a/1.0.0": meta,
               "https://registry.npmjs.org/a/-/a-1.0.0.tgz": DATA}
    assert fetch_npm("a", "1.0.0", None, lambda url, limit: answers[url]).verified_by == "sha1"
    answers["https://registry.npmjs.org/a/1.0.0"] = b"{}"
    with pytest.raises(FetchError, match="no_published_hash"):
        fetch_npm("a", "1.0.0", None, lambda url, limit: answers[url])


def test_pypi_prefers_the_sdist_and_names_the_files_left_out():
    digest = hashlib.sha256(DATA).hexdigest()
    host = "https://files.pythonhosted.org/"
    files = [{"filename": name, "packagetype": kind, "url": host + name,
              "digests": {"sha256": digest}}
             for name, kind in (("a-1-cp311-win.whl", "bdist_wheel"), ("a-1.tar.gz", "sdist"),
                                ("a-1-py3-none-any.whl", "bdist_wheel"))]

    def get(url, limit):
        return json.dumps({"urls": files}).encode() if url.endswith("/json") else DATA

    file = fetch_pypi("a", "1", get)
    assert file.filename == "a-1.tar.gz"
    assert file.not_scanned == ("a-1-py3-none-any.whl", "a-1-cp311-win.whl")
    files[1]["digests"]["sha256"] = "0" * 64
    with pytest.raises(FetchError, match="hash_mismatch"):
        fetch_pypi("a", "1", get)
    files.clear()
    with pytest.raises(FetchError, match="no_published_file"):
        fetch_pypi("a", "1", get)


@pytest.mark.parametrize("url", ["http://registry.npmjs.org/a", "https://evil.example/a",
                                 "https://registry.npmjs.org@evil.example/a",
                                 "https://registry.npmjs.org:8443/a", "file:///etc/passwd"])
def test_only_official_https_hosts_even_after_a_redirect(url):
    with pytest.raises(FetchError, match="url_not_allowed"):
        fetching.http_get(url, 10)
    request = urllib.request.Request("https://pypi.org/a")
    with pytest.raises(FetchError, match="url_not_allowed"):
        fetching._CheckedRedirect().redirect_request(request, None, 302, "", {}, url)


# --- decision and report ---------------------------------------------------------------------

def test_malicious_package_is_explained_and_sets_exit_code_1():
    report, code = run([dep()], ask=llm([MALICIOUS]))
    row, = report["dependencies"]
    assert (code, row["status"], row["stage"]) == (1, "malicious", "llm")
    assert row["evidence"][0]["line"] == 1
    text = format_text(report)
    assert "index.js:1" in text and "ML score 0.500" in text
    assert "\x1b" not in text


def test_below_threshold_is_benign_without_an_llm_call():
    report, code = run([dep()], score=0.093, ask=llm([]))
    assert (code, report["status"], report["summary"]["sent_to_llm"]) == (0, "complete", 0)


def test_suspicious_package_is_not_benign_when_the_llm_is_off_or_fails():
    for ask in (llm_disabled, llm([TransportError("x")]), llm(["not json"])):
        report, code = run([dep()], ask=ask)
        assert (code, report["dependencies"][0]["status"]) == (2, "inconclusive")
    report, _ = run([dep()])
    assert report["summary"]["sent_to_llm"] == 0


@pytest.mark.parametrize("data", [b"not an archive", DATA[:-30], tgz({})])
def test_unreadable_archive_is_never_benign(data):
    report, code = run([dep()], score=0.0, ask=llm([BENIGN]), file=package(data))
    row, = report["dependencies"]
    assert (code, row["status"], row["ml_score"]) == (2, "inconclusive", None)
    assert row["warnings"]


def tgz_with_link():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo("package/index.js")
        info.size = len(b"eval(x)\n")
        archive.addfile(info, io.BytesIO(b"eval(x)\n"))
        link = tarfile.TarInfo("package/lib.js")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        archive.addfile(link)
    return buffer.getvalue()


@pytest.mark.parametrize("score", [0.0, 0.5])  # decided by ML, then by the LLM
@pytest.mark.parametrize("data", [
    tgz_with_link(), tgz({"index.js": "eval(x)\n", "b.js": "\0eval(x)"})])
def test_archive_with_unread_files_keeps_its_score_but_is_never_benign(data, score):
    report, code = run([dep()], score=score, ask=llm([BENIGN]), file=package(data))
    row, = report["dependencies"]
    assert (code, row["status"], row["reason"]) == (2, "inconclusive", "archive_not_fully_read")
    assert (row["ml_score"], row["warnings"]) == (score, ["files_not_read"])


def test_truncated_archive_is_never_benign(monkeypatch):
    read = scanning.read_archive_bytes
    monkeypatch.setattr(scanning, "read_archive_bytes",
                        lambda data, name: read(data, name, Limits(max_files=1)))
    report, code = run([dep()], score=0.0)
    row, = report["dependencies"]
    assert (code, row["status"], row["reason"]) == (2, "inconclusive", "archive_not_fully_read")
    assert row["warnings"] == ["archive_over_size_limits"]


def test_archive_with_unread_files_can_still_be_malicious():
    report, code = run([dep()], ask=llm([MALICIOUS]), file=package(tgz_with_link()))
    assert (code, report["dependencies"][0]["status"]) == (1, "malicious")


def test_dropped_dataset_metadata_does_not_block_benign():
    data = tgz({"index.js": "", "package_info-a.json": "{}"})
    report, code = run([dep()], score=0.0, file=package(data))
    assert (code, report["dependencies"][0]["warnings"]) == (0, [])


def test_llm_stops_after_a_quota_error():
    ask = llm([TransportError("quota", kind="rate_limited"), BENIGN])
    report, code = run([dep("a"), dep("b")], ask=ask)
    assert code == 2
    assert [r["llm_reason"] for r in report["dependencies"]] == ["rate_limited"] * 2
    assert report["summary"]["sent_to_llm"] == 1


def test_llm_calls_keep_the_configured_interval():
    sleeps = []
    run([dep("a"), dep("b")], ask=llm([BENIGN, BENIGN], sleeps))
    assert sleeps == [4.5]


def test_download_error_and_unsupported_entry_make_the_scan_incomplete():
    def missing(dependency):
        raise FetchError("not_on_registry")

    unsupported = {"ecosystem": "pypi", "line": 2, "declaration": "x>=1",
                   "status": "unsupported", "reason": "No."}
    report, code = scan([dep(), unsupported], lambda f, e: 0.0, llm_disabled, CONFIG, "r",
                        get_file=missing)
    assert code == 2
    assert [r["status"] for r in report["dependencies"]] == ["error", "unsupported"]
    assert "not_on_registry" in format_text(report) and "x>=1" in format_text(report)


def test_repeated_package_is_scanned_once():
    calls = []

    def get_file(dependency):
        calls.append(dependency["package"])
        return package()

    report, _ = scan([dep("A.b", "pypi"), dep("a_B", "pypi")], lambda f, e: 0.0, llm_disabled,
                     CONFIG, "r", get_file=get_file)
    assert calls == ["A.b"]
    assert report["summary"]["declared_entries"] == 2


def test_benign_package_still_warns_about_files_not_scanned():
    report, _ = run([dep()], score=0.0, file=package(not_scanned=("a.whl",)))
    assert "other_published_files_not_scanned" in format_text(report)


def test_unselected_prompt_or_other_selector_is_refused():
    for change in ({"prompt": "UNSELECTED"}, {"prompt": "few_shot"},
                   {"file_selector": "selector-v1"}):
        with pytest.raises(ValueError):
            make_llm({**SETTINGS, **change}, None)


# --- command line and model file --------------------------------------------------------------

@pytest.fixture
def model(tmp_path):
    pytest.importorskip("sklearn")
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier

    from kltn.baselines import forest
    from kltn.baselines.ml import EXTRA, FEATURE_SETS
    from kltn.features.schema import FEATURE_SCHEMA_VERSION

    names = FEATURE_SETS["main"] + EXTRA
    rng = np.random.default_rng(0)
    x = rng.normal(size=(200, len(names)))
    fitted = RandomForestClassifier(20, random_state=0).fit(x, (x[:, 0] + x[:, 3] > 0).astype(int))
    path = tmp_path / "model.npz"
    forest.save(forest.from_sklearn(fitted, {
        "feature_schema": FEATURE_SCHEMA_VERSION, "feature_set": "main",
        "feature_names": names}), path)
    return path, fitted, x


def test_exported_forest_scores_like_scikit_learn(model):
    from kltn.baselines import forest

    path, fitted, x = model
    loaded = forest.load(path)
    expected = fitted.predict_proba(x)[:, 1]
    assert [loaded.score_vector(row) for row in x] == pytest.approx(expected, abs=1e-6)


def test_model_for_other_features_or_a_damaged_file_is_refused(model, tmp_path):
    from kltn.baselines import forest

    loaded = forest.load(model[0])
    other = tmp_path / "other.npz"
    forest.save(forest.Forest(**{**loaded.__dict__, "meta": {**loaded.meta,
                                                             "feature_schema": "9"}}), other)
    with pytest.raises(ValueError, match="other features"):
        forest.load(other)
    other.write_bytes(b"PK\x03\x04 broken")
    with pytest.raises(ValueError, match="not a kltn model"):
        forest.load(other)


def test_scan_command_with_a_local_archive(model, tmp_path, capsys):
    archive = tmp_path / "a.tgz"
    archive.write_bytes(DATA)
    output = tmp_path / "report.json"
    code = cli.main(["scan", "--archive", f"npm:@s/a@1.0.0={archive}", "--no-llm", "--model",
                     str(model[0]), "--format", "json", "--output", str(output)])
    printed = json.loads(capsys.readouterr().out)
    assert printed == json.loads(output.read_text())
    row, = printed["dependencies"]
    assert (row["package"], row["artifact"]["source"]) == ("@s/a", "local")
    assert (code, row["status"]) == (2, "inconclusive")  # no hash to check the file against


@pytest.mark.parametrize(("integrity", "expected"), [
    (sri(DATA), (0, "benign", None, "sha512", [])),
    (sri(b"other"), (2, "inconclusive", "local_archive_hash_mismatch", None,
                          ["local_archive_hash_mismatch"])),
    (f"{sri(DATA, 'sha1')} {sri(b'other')}",
     (2, "inconclusive", "local_archive_hash_mismatch", None, ["local_archive_hash_mismatch"])),
    (None, (2, "inconclusive", "local_archive_not_verified", None,
            ["local_archive_not_verified"])),
])
def test_local_archive_is_checked_against_the_lockfile_hash(tmp_path, integrity, expected):
    path = tmp_path / "a.tgz"
    path.write_bytes(DATA)
    extra = {"integrity": integrity} if integrity else {}
    report, code = run([dep(**extra)], score=0.0, local={("npm", "a", "1.0.0"): path})
    row, = report["dependencies"]
    assert (code, row["status"], row["reason"], row["artifact"]["verified_by"],
            row["warnings"]) == expected
    assert all(warning in format_text(report) for warning in row["warnings"])


@pytest.mark.parametrize(("extra", "warning"), [
    ({"integrity": sri(b"other")}, "local_archive_hash_mismatch"),
    ({}, "local_archive_not_verified"),
])
def test_unverified_local_archive_can_still_be_malicious(tmp_path, extra, warning):
    path = tmp_path / "a.tgz"
    path.write_bytes(DATA)
    report, code = run([dep(**extra)], ask=llm([MALICIOUS]),
                       local={("npm", "a", "1.0.0"): path})
    row, = report["dependencies"]
    assert (code, row["status"]) == (1, "malicious")
    assert row["warnings"] == [warning]


def test_local_archive_with_an_unusable_lockfile_hash_is_an_error(tmp_path):
    path = tmp_path / "a.tgz"
    path.write_bytes(DATA)
    report, code = run([dep(integrity="md5-xx")], score=0.0, local={("npm", "a", "1.0.0"): path})
    row, = report["dependencies"]
    assert (code, row["status"], row["reason"]) == (2, "error", "unsupported_integrity")


def test_scan_command_reports_bad_input_with_exit_code_2(model, tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    base = ["--model", str(model[0])]
    for argv in (["scan", *base, "--no-llm"],
                 ["scan", *base, "--no-llm", "--package", "npm:../x@1"],
                 ["scan", *base, "--no-llm", str(tmp_path / "missing/requirements.txt")],
                 ["scan", "--no-llm", "--model", str(tmp_path / "none"), "--package", "npm:a@1"],
                 ["scan", *base, "--package", "npm:a@1.0.0"]):
        assert cli.main(argv) == 2
        assert "kltn scan:" in capsys.readouterr().err
