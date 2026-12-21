"""Lop 5 kiem tra nhan lanh tinh: goi "lanh" bi cong cu phat hien bao doc.

Mot goi lanh bi bao doc co hai kha nang: (1) cong cu bao nham (FP that) hoac (2) nhan sai,
goi do thuc ra doc/bi chen ma. Bang chung doc lap voi moi phuong phap:
- OSV (osv.dev): co muc ``MAL-*`` cho dung phien ban (OSV co the da them sau luc chon mau);
- registry: phien ban da bi go khoi npm/PyPI, hoac npm thay bang goi giu cho
  ``0.0.1-security`` (thuong la do bi xac nhan doc).
Ket qua chi la goi y cho nguoi kiem tra tay; khong tu doi nhan. Chi doi nhan khi co bang
chung doc lap, khong vi mot cong cu bao doc (tranh thien vi cho cong cu do).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_ECOSYSTEM = {"npm": "npm", "pypi": "PyPI"}
NPM_REGISTRY = "https://registry.npmjs.org/"
PYPI_JSON = "https://pypi.org/pypi/"


def name_version(sample_id: str) -> tuple[str, str, str]:
    """``(ecosystem, ten, phien ban)``; tra lai dau ``/`` cho npm scoped viet ``@scope@ten``."""
    ecosystem, rest = sample_id.split(":", 1)
    name, version = rest.rsplit("@", 1)
    if ecosystem == "npm" and name.startswith("@") and "/" not in name and "@" in name[1:]:
        scope, bare = name[1:].split("@", 1)
        name = f"@{scope}/{bare}"
    return ecosystem, name, version


def flagged_benign(
    truth: dict[str, dict], methods: dict[str, dict[str, bool | None]]
) -> list[dict]:
    """Goi lanh bi it nhat mot phuong phap gan co doc; ``methods``: ten -> {khoa: co}."""
    out = []
    for key, info in truth.items():
        if info["label"] != "benign":
            continue
        by = [m for m, flags in methods.items() if flags.get(key) is True]
        if by:
            eco, name, version = name_version(info["sample_id"])
            out.append(
                {
                    "sample_id": info["sample_id"],
                    "ecosystem": eco,
                    "name": name,
                    "version": version,
                    "flagged_by": "+".join(by),
                }
            )
    return sorted(out, key=lambda r: (-r["flagged_by"].count("+"), r["sample_id"]))


def _post(url: str, payload: dict, timeout: float = 30) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (URL co dinh)
        return json.load(resp)


def osv_lookup(
    rows: list[dict], post: Callable[[str, dict], dict] = _post, chunk: int = 500
) -> None:
    """Them ``osv_ids`` va ``osv_malicious`` (co muc MAL-*) vao tung dong, tai cho.

    Chi gui ten + phien ban goi toi API cong khai cua OSV; khong tai hay chay gi ca.
    """
    for i in range(0, len(rows), chunk):
        part = rows[i : i + chunk]
        queries = [
            {
                "package": {"name": r["name"], "ecosystem": OSV_ECOSYSTEM[r["ecosystem"]]},
                "version": r["version"],
            }
            for r in part
        ]
        results = post(OSV_BATCH_URL, {"queries": queries}).get("results", [])
        if len(results) != len(part):
            raise ValueError("OSV tra ve so ket qua khac so truy van")
        for r, res in zip(part, results, strict=True):
            ids = sorted(v["id"] for v in res.get("vulns") or [])
            r["osv_ids"] = " ".join(ids)
            r["osv_malicious"] = int(any(x.startswith("MAL-") for x in ids))


def _get(url: str, timeout: float = 30) -> dict | None:
    """JSON cua ``url``; None neu 404 (khong ton tai)."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 (URL co dinh)
            return json.load(resp)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def registry_status(row: dict, get: Callable[[str], dict | None] = _get) -> str:
    """``present`` / ``version_removed`` / ``package_removed`` / ``security_placeholder``
    / ``unknown`` (loi mang). Chi doc metadata, khong tai archive."""
    try:
        if row["ecosystem"] == "npm":
            doc = get(NPM_REGISTRY + urllib.parse.quote(row["name"], safe="@"))
            if doc is None:
                return "package_removed"
            versions = doc.get("versions") or {}
            if any(v.endswith("-security") for v in versions):
                return "security_placeholder"
            return "present" if row["version"] in versions else "version_removed"
        doc = get(f"{PYPI_JSON}{urllib.parse.quote(row['name'])}/json")
        if doc is None:
            return "package_removed"
        return "present" if row["version"] in (doc.get("releases") or {}) else "version_removed"
    except Exception:  # noqa: BLE001 (mang loi -> khong ket luan)
        return "unknown"
