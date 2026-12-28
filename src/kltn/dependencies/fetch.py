"""Download one published package file from npm or PyPI into memory. Never installs it.

- Only HTTPS to the official registry hosts, redirects included.
- The size is capped, and the bytes must match the hash the lockfile or the registry gives.
- Nothing is written to disk or unpacked here; ``kltn.data.archive`` reads the bytes statically.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

NPM, PYPI = "https://registry.npmjs.org", "https://pypi.org"
ALLOWED_HOSTS = frozenset({"registry.npmjs.org", "pypi.org", "files.pythonhosted.org"})
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
MAX_METADATA_BYTES = 32 * 1024 * 1024
TIMEOUT_S = 60.0
_ALGORITHMS = ("sha512", "sha384", "sha256", "sha1")  # strongest first; sha1: old npm packages
_SDIST_SUFFIXES = (".tar.gz", ".zip", ".tar.bz2", ".tgz")

Get = Callable[[str, int], bytes]


class FetchError(Exception):
    """The package file could not be obtained or verified. ``reason`` is a short code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class PackageFile:
    filename: str
    data: bytes
    sha256: str
    source: str  # "registry" or "local"
    url: str | None = None
    verified_by: str | None = None  # hash algorithm that matched; None if none did
    not_scanned: tuple[str, ...] = ()  # other published files of the same version
    hash_mismatch: bool = False  # a local file that differs from the lockfile hash


def _check_url(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS or parts.port or \
            parts.username:
        raise FetchError("url_not_allowed")


class _CheckedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_get(url: str, limit: int) -> bytes:
    _check_url(url)
    opener = urllib.request.build_opener(_CheckedRedirect)
    request = urllib.request.Request(url, headers={"User-Agent": "kltn-scan"})
    try:
        with opener.open(request, timeout=TIMEOUT_S) as response:
            data = response.read(limit + 1)
    except urllib.error.HTTPError as exc:
        raise FetchError("not_on_registry" if exc.code in (404, 410)
                         else f"http_{exc.code}") from None
    except (OSError, ValueError):  # URLError and timeouts are OSError
        raise FetchError("network_error") from None
    if len(data) > limit:
        raise FetchError("file_too_large")
    return data


def _json(get: Get, url: str) -> dict:
    try:
        document = json.loads(get(url, MAX_METADATA_BYTES))
    except (ValueError, RecursionError):
        raise FetchError("invalid_registry_metadata") from None
    if not isinstance(document, dict):
        raise FetchError("invalid_registry_metadata")
    return document


def _expected(integrity: object) -> tuple[str, bytes] | None:
    """The strongest usable hash of an npm ``integrity`` string."""
    found = {}
    for item in integrity.split() if isinstance(integrity, str) else ():
        algorithm, _, value = item.partition("-")
        try:
            found.setdefault(algorithm, base64.b64decode(value.split("?")[0], validate=True))
        except (binascii.Error, ValueError):
            continue
    return next(((name, found[name]) for name in _ALGORITHMS if name in found), None)


def _verify(data: bytes, algorithm: str, digest: bytes) -> None:
    if not hmac.compare_digest(hashlib.new(algorithm, data).digest(), digest):
        raise FetchError("hash_mismatch")


def fetch_npm(package: str, version: str, integrity: str | None = None,
              get: Get = http_get) -> PackageFile:
    """``integrity`` comes from the lockfile; without it the registry's own value is used."""
    expected = _expected(integrity)
    if integrity and expected is None:
        raise FetchError("unsupported_integrity")
    if expected is None:
        name = urllib.parse.quote(package, safe="@")
        dist = _json(get, f"{NPM}/{name}/{urllib.parse.quote(version, safe='')}").get("dist")
        dist = dist if isinstance(dist, dict) else {}
        expected = _expected(dist.get("integrity"))
        shasum = dist.get("shasum")
        if expected is None and isinstance(shasum, str) and re.fullmatch(r"[0-9a-f]{40}", shasum):
            expected = ("sha1", bytes.fromhex(shasum))
        if expected is None:
            raise FetchError("no_published_hash")
    filename = f"{package.rsplit('/', 1)[-1]}-{version}.tgz"
    url = f"{NPM}/{package}/-/{filename}"
    data = get(url, MAX_ARCHIVE_BYTES)
    _verify(data, *expected)
    return PackageFile(filename, data, hashlib.sha256(data).hexdigest(), "registry", url,
                       expected[0])


def _pypi_order(item: dict) -> tuple:
    """Source archive first (what the model was trained on), then the most generic wheel."""
    name = item["filename"]
    source = item.get("packagetype") == "sdist" and name.endswith(_SDIST_SUFFIXES)
    return (not source, not name.endswith(".whl"), not name.endswith("-none-any.whl"), name)


def fetch_pypi(package: str, version: str, get: Get = http_get) -> PackageFile:
    path = "/".join(urllib.parse.quote(part, safe="") for part in (package, version))
    files = _json(get, f"{PYPI}/pypi/{path}/json").get("urls")
    files = [f for f in files if isinstance(f, dict) and isinstance(f.get("filename"), str)
             and isinstance(f.get("url"), str)] if isinstance(files, list) else []
    if not files:
        raise FetchError("no_published_file")
    chosen, *others = sorted(files, key=_pypi_order)
    digests = chosen.get("digests")
    expected = digests.get("sha256") if isinstance(digests, dict) else None
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise FetchError("no_published_hash")
    data = get(chosen["url"], MAX_ARCHIVE_BYTES)
    _verify(data, "sha256", bytes.fromhex(expected))
    return PackageFile(chosen["filename"], data, expected, "registry", chosen["url"], "sha256",
                       tuple(item["filename"] for item in others))


def read_local(path: Path, integrity: str | None = None) -> PackageFile:
    """A file the user supplies, compared with the lockfile hash when there is one.

    A mismatch is recorded, not raised: a repackaged copy, such as a Datadog ZIP, never has the
    hash of the published file. The caller must not call a file benign unless the hash matched.
    """
    expected = _expected(integrity)
    if integrity and expected is None:
        raise FetchError("unsupported_integrity")
    try:
        if path.stat().st_size > MAX_ARCHIVE_BYTES:
            raise FetchError("file_too_large")
        data = path.read_bytes()
    except OSError:
        raise FetchError("local_file_unreadable") from None
    matched = expected is not None and hmac.compare_digest(
        hashlib.new(expected[0], data).digest(), expected[1])
    return PackageFile(path.name, data, hashlib.sha256(data).hexdigest(), "local",
                       verified_by=expected[0] if matched else None,
                       hash_mismatch=expected is not None and not matched)


def fetch(dependency: dict, get: Get = http_get) -> PackageFile:
    if dependency["ecosystem"] == "npm":
        return fetch_npm(dependency["package"], dependency["version"],
                         dependency.get("integrity"), get)
    return fetch_pypi(dependency["package"], dependency["version"], get)
