"""Read npm package-lock v3 metadata without accessing the registry."""

import json
import re

from . import unique_json_fields

LOCKFILE_VERSION = 3
_REGISTRY = "https://registry.npmjs.org"
_PACKAGE_PART = r"[A-Za-z0-9][A-Za-z0-9._~-]*"
_PACKAGE_NAME = re.compile(rf"(?:@{_PACKAGE_PART}/)?{_PACKAGE_PART}")
_NUMBER = r"(?:0|[1-9][0-9]*)"
_PRERELEASE_PART = rf"(?:{_NUMBER}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
_VERSION = re.compile(
    rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}"
    rf"(?:-{_PRERELEASE_PART}(?:\.{_PRERELEASE_PART})*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


class UnsupportedLockfileVersion(ValueError):
    """The lockfile declares an integer version outside the parser's scope."""


def parse_package_lock(text: str) -> list[dict[str, str]]:
    lockfile = json.loads(text, object_pairs_hook=unique_json_fields)
    if not isinstance(lockfile, dict):
        raise TypeError("package-lock.json must contain a JSON object.")
    version = lockfile.get("lockfileVersion")
    if type(version) is not int:
        raise TypeError("lockfileVersion must be an integer.")
    if version != LOCKFILE_VERSION:
        raise UnsupportedLockfileVersion(f"Only lockfileVersion {LOCKFILE_VERSION} is supported.")
    packages = lockfile.get("packages")
    if not isinstance(packages, dict):
        raise TypeError("The lockfile must contain a packages object.")
    return [_package_entry(path, packages[path]) for path in sorted(packages) if path]


def _package_entry(path: str, metadata: object) -> dict[str, str]:
    entry = {"ecosystem": "npm", "path": path, "status": "unsupported"}
    if not isinstance(metadata, dict):
        return {**entry, "reason": "Package metadata must be an object."}
    for key in ("version", "resolved", "integrity"):
        if isinstance(metadata.get(key), str):
            entry[key] = metadata[key]

    # The installation path provides the name unless it is an npm alias.
    _, separator, installed_name = f"/{path}".rpartition("/node_modules/")
    name = metadata.get("name", installed_name)
    if isinstance(name, str) and _PACKAGE_NAME.fullmatch(name):
        entry["package"] = name

    if metadata.get("link"):
        return {**entry, "reason": "Linked dependency."}
    if not separator or any(part in {"", ".", ".."} for part in path.split("/")):
        return {**entry, "reason": "Path must identify a package under node_modules."}
    if not _PACKAGE_NAME.fullmatch(installed_name) or "package" not in entry:
        return {**entry, "reason": "Missing or malformed npm package name."}
    version = entry.get("version", "")
    if not _VERSION.fullmatch(version):
        return {**entry, "reason": "An exact npm version is required."}

    name = entry["package"]
    archive_name = name.rsplit("/", 1)[-1]
    if entry.get("resolved") != f"{_REGISTRY}/{name}/-/{archive_name}-{version}.tgz":
        return {**entry, "reason": "Missing a matching npm registry tarball URL."}
    entry["status"] = "parsed"
    return entry
