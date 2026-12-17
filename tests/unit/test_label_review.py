"""Kiem tra liet ke goi lanh bi bao doc va tra OSV (OSV gia, khong dung mang)."""

import pytest

from kltn.evaluation.label_review import (
    OSV_BATCH_URL,
    flagged_benign,
    name_version,
    osv_lookup,
    registry_status,
)


def test_name_version_restores_npm_scope():
    assert name_version("npm:@sc@pkg@1.0.0") == ("npm", "@sc/pkg", "1.0.0")
    assert name_version("pypi:requests@2.31.0") == ("pypi", "requests", "2.31.0")


def test_flagged_benign_lists_only_benign_flagged():
    truth = {
        "a": {"sample_id": "npm:a@1", "label": "benign"},
        "b": {"sample_id": "npm:b@1", "label": "benign"},
        "c": {"sample_id": "npm:c@1", "label": "malicious"},
    }
    methods = {"ml": {"a": True, "b": False, "c": True}, "gd": {"a": True, "b": None}}
    rows = flagged_benign(truth, methods)
    assert [(r["sample_id"], r["flagged_by"]) for r in rows] == [("npm:a@1", "ml+gd")]


def test_osv_lookup_marks_mal_entries():
    rows = [
        {"ecosystem": "npm", "name": "a", "version": "1"},
        {"ecosystem": "pypi", "name": "b", "version": "2"},
    ]
    calls = []

    def fake_post(url, payload):
        calls.append((url, payload))
        return {"results": [{"vulns": [{"id": "MAL-2025-1"}, {"id": "GHSA-x"}]}, {}]}

    osv_lookup(rows, post=fake_post)
    assert calls[0][0] == OSV_BATCH_URL
    assert calls[0][1]["queries"][1]["package"]["ecosystem"] == "PyPI"
    assert rows[0]["osv_malicious"] == 1 and rows[0]["osv_ids"] == "GHSA-x MAL-2025-1"
    assert rows[1]["osv_malicious"] == 0 and rows[1]["osv_ids"] == ""


def test_osv_lookup_rejects_mismatched_answer():
    with pytest.raises(ValueError):
        osv_lookup(
            [{"ecosystem": "npm", "name": "a", "version": "1"}], post=lambda u, p: {"results": []}
        )


def test_registry_status():
    npm = {"ecosystem": "npm", "name": "@sc/a", "version": "1.0.0"}
    assert registry_status(npm, get=lambda u: {"versions": {"1.0.0": {}}}) == "present"
    assert registry_status(npm, get=lambda u: {"versions": {"2.0.0": {}}}) == "version_removed"
    assert registry_status(npm, get=lambda u: {"versions": {"0.0.1-security": {}}}) == (
        "security_placeholder"
    )
    assert registry_status(npm, get=lambda u: None) == "package_removed"
    seen = []
    registry_status(npm, get=lambda u: seen.append(u) or None)
    assert seen[0].endswith("/@sc%2Fa")
    py = {"ecosystem": "pypi", "name": "b", "version": "2"}
    assert registry_status(py, get=lambda u: {"releases": {"2": []}}) == "present"

    def boom(u):
        raise OSError("mang loi")

    assert registry_status(py, get=boom) == "unknown"
