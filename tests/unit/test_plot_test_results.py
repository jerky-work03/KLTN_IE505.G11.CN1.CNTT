"""Kiem tra so lieu dua vao hinh tap test (T58): doc bang da commit, khong ve."""

import csv
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TABLES = ROOT / "results" / "tables"

pytest.importorskip("numpy")


@pytest.fixture(scope="module")
def plot():
    spec = importlib.util.spec_from_file_location(
        "plot_test_results", ROOT / "scripts" / "plot_test_results.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_f1_and_interval_match_the_documented_test_results(plot):
    data = plot.load_methods(TABLES / "test_methods.csv")
    assert (data["all"]["malicious"], data["all"]["benign"]) == (627, 603)
    # docs/llm-eval.md, bang "Ket qua tren tap test"
    documented = {
        ("all", "GuardDog"): (0.808, 0.784, 0.832),
        ("all", "ML"): (0.889, 0.870, 0.905),
        ("all", "LLM"): (0.866, 0.845, 0.887),
        ("all", "Pipeline"): (0.846, 0.825, 0.869),
        ("npm", "ML"): (0.877, 0.850, 0.902),
        ("npm", "LLM"): (0.792, 0.752, 0.830),
        ("pypi", "LLM"): (0.926, 0.903, 0.947),
        ("pypi", "Pipeline"): (0.897, 0.871, 0.921),
    }
    for (eco, method), (f1, low, high) in documented.items():
        got = data[eco][method]["F1"]
        assert got[0] == pytest.approx(f1, abs=0.0006)
        assert got[1:] == pytest.approx((low, high), abs=0.005)


def test_category_leaves_out_the_screening_row(plot):
    data = plot.load_category(TABLES / "test_category.csv")
    assert set(data["npm"]["compromised_lib"]) == {"n", "GuardDog", "ML", "LLM", "Pipeline"}
    assert data["pypi"]["compromised_lib"]["n"] == 16
    assert data["npm"]["malicious_intent"]["ML"][0] == pytest.approx(234 / 253)


def test_injection_counts_packages_not_attempts(plot):
    data = plot.load_injection(TABLES / "test_injection.csv")
    assert data["all"][("llm", "defended")][:2] == (3, 59)
    assert data["all"][("hybrid", "defended")][:2] == (3, 54)
    assert set(data) == {"all", "npm", "pypi"}


def test_robustness_keeps_the_four_methods_and_the_control(plot):
    data = plot.load_robustness(TABLES / "test200_robustness.csv")
    assert set(data) == {"all", "npm", "pypi"}
    for methods in data.values():
        assert set(methods) == {"GuardDog", "ML", "LLM", "Pipeline"}
        assert all(set(v) == {name for name, _ in plot.TRANSFORMS} for v in methods.values())
    assert data["all"]["GuardDog"]["call_indirection"][:2] == (11, 152)
    # Nguong 0,170, khong phai buoc sang loc; truoc bien doi la ban goc, khong phai identity.
    assert data["all"]["ML"]["call_indirection"][:2] == (4, 160)
    assert data["all"]["LLM"]["call_indirection"][:2] == (3, 143)
    assert data["all"]["Pipeline"]["call_indirection"][:2] == (7, 131)


def test_table_that_disagrees_with_its_counts_is_rejected(plot, tmp_path):
    with (TABLES / "test_methods.csv").open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    rows[0]["f1"] = "0.9000"
    path = tmp_path / "test_methods.csv"
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    with pytest.raises(SystemExit, match="f1"):
        plot.load_methods(path)


def test_labels_round_half_up_with_a_decimal_comma(plot):
    assert [plot.vi(5 / 16), plot.vi(3 / 16), plot.vi(1.0), plot.vi(0.2, 1)] == [
        "0,313", "0,188", "1,000", "0,2",
    ]


def test_figures_are_written(plot, tmp_path):
    pytest.importorskip("matplotlib")
    assert plot.main(["--tables", str(TABLES), "--out", str(tmp_path)]) == 0
    names = {p.name for p in tmp_path.iterdir()}
    assert names == {
        "test_methods.png", "test_category.png", "test_injection.png", "test_robustness.png",
    }
