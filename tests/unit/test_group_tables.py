"""Kiem tra bang tong hop T50-T53 (du lieu gia)."""

import pytest

from kltn.evaluation.group_tables import category_table, method_table, ml_flags, routing_table


def truth():
    rows = {
        "npm:a@1": ("npm", "malicious"),
        "npm:b@1": ("npm", "malicious"),
        "npm:c@1": ("npm", "benign"),
        "npm:d@1": ("npm", "benign"),
        "pypi:e@1": ("pypi", "malicious"),
        "pypi:f@1": ("pypi", "benign"),
    }
    return {k: {"sample_id": k, "ecosystem": e, "label": lab} for k, (e, lab) in rows.items()}


SCORES = {"npm:a@1": 0.9, "npm:b@1": 0.05, "npm:c@1": 0.5, "npm:d@1": 0.01, "pypi:f@1": 0.02}


def test_method_table_counts_missing_malicious_as_miss():
    rows = method_table(truth(), {"ML": ml_flags(SCORES, 0.3)})
    all_ = rows[0]
    # pypi:e khong co diem -> bo sot; npm:c bi bao nham
    assert (all_["tp"], all_["fn"], all_["fp"], all_["tn"]) == (1, 2, 1, 2)
    assert [r["ecosystem"] for r in rows] == ["all", "npm", "pypi"]


def test_routing_table_routes_missing_scores_and_rescales():
    rows = routing_table(truth(), SCORES, 0.04, prevalences=(0.5, 0.01))
    all_ = rows[0]
    # gui: a (0,9), b (0,05), c (0,5), e (khong co diem -> gui LLM)
    assert all_["routed"] == 4 and all_["mal_kept"] == 3 and all_["benign_routed"] == 1
    assert all_["llm_call_reduction"] == pytest.approx(1 - 4 / 6)
    assert all_["reduction_at_0.01"] == pytest.approx(1 - (0.01 * 1.0 + 0.99 * (1 / 3)))


def test_category_table_by_ecosystem_and_type():
    cats = {
        "npm:a@1": "malicious_intent",
        "npm:b@1": "compromised_lib",
        "pypi:e@1": "malicious_intent",
    }
    rows = category_table(truth(), cats, {"ML": ml_flags(SCORES, 0.3)})
    got = {(r["ecosystem"], r["category"]): (r["n"], r["caught"]) for r in rows}
    assert got == {
        ("npm", "compromised_lib"): (1, 0),
        ("npm", "malicious_intent"): (1, 1),
        ("pypi", "malicious_intent"): (1, 0),
    }
