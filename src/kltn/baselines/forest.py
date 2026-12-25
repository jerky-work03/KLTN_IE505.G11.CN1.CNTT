"""Store a fitted Random Forest as plain arrays and score packages with numpy only.

A pickled scikit-learn model runs code when it is loaded and depends on the library version.
This file format has numbers and one JSON text, is read with ``allow_pickle=False``, and lets
the CLI score a package without scikit-learn.
"""

from __future__ import annotations

import json
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from kltn.baselines.ml import EXTRA, FEATURE_SETS
from kltn.features.schema import FEATURE_SCHEMA_VERSION

FORMAT_VERSION = 1
SCORE_DECIMALS = 6  # like results/screening_threshold.json, so a tie with the threshold is stable
_ARRAYS = ("roots", "feature", "threshold", "left", "right", "value")


@dataclass(frozen=True)
class Forest:
    meta: dict
    roots: np.ndarray  # index of the first node of every tree
    feature: np.ndarray
    threshold: np.ndarray
    left: np.ndarray  # child index over all trees; -1 marks a leaf
    right: np.ndarray
    value: np.ndarray  # share of the malicious class in the node

    @property
    def feature_names(self) -> list[str]:
        return self.meta["feature_names"]

    def score_vector(self, x: np.ndarray) -> float:
        x = np.asarray(x, dtype=np.float32)  # scikit-learn compares float32 inputs
        nodes = self.roots.copy()
        for _ in range(len(self.left)):  # a tree is never deeper than its node count
            inner = np.flatnonzero(self.left[nodes] >= 0)
            if not len(inner):
                return round(float(self.value[nodes].mean()), SCORE_DECIMALS)
            at = nodes[inner]
            goes_left = x[self.feature[at]] <= self.threshold[at]
            nodes[inner] = np.where(goes_left, self.left[at], self.right[at])
        raise ValueError("model file has a cycle")

    def score(self, features: Mapping[str, float], ecosystem: str) -> float:
        row = {**features, "is_pypi": float(ecosystem == "pypi")}
        return self.score_vector(np.array([float(row[name]) for name in self.feature_names]))


def from_sklearn(model, meta: dict) -> Forest:
    """Copy the trees of a fitted binary ``RandomForestClassifier`` (classes 0 and 1)."""
    if list(model.classes_) != [0, 1]:
        raise ValueError("expected a binary model with classes 0 and 1")
    parts: dict[str, list[np.ndarray]] = {name: [] for name in _ARRAYS[1:]}
    roots, offset = [], 0
    for estimator in model.estimators_:
        tree = estimator.tree_
        leaf = tree.children_left < 0
        counts = tree.value[:, 0, :]
        roots.append(offset)
        parts["feature"].append(np.where(leaf, 0, tree.feature))
        parts["threshold"].append(np.where(leaf, 0.0, tree.threshold))
        parts["left"].append(np.where(leaf, -1, tree.children_left + offset))
        parts["right"].append(np.where(leaf, -1, tree.children_right + offset))
        parts["value"].append(counts[:, 1] / counts.sum(axis=1))
        offset += tree.node_count
    types = {"feature": np.int32, "threshold": np.float64, "left": np.int32, "right": np.int32,
             "value": np.float64}
    return Forest(meta={**meta, "format_version": FORMAT_VERSION},
                  roots=np.array(roots, dtype=np.int32),
                  **{name: np.concatenate(parts[name]).astype(types[name]) for name in types})


def save(forest: Forest, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as stream:
        np.savez_compressed(stream, meta=np.array(json.dumps(forest.meta)),
                            **{name: getattr(forest, name) for name in _ARRAYS})


def load(path: Path) -> Forest:
    """Read a model file. Raise ``ValueError`` when it does not fit this code's features."""
    try:
        with np.load(path, allow_pickle=False) as data:
            meta = json.loads(str(data["meta"]))
            arrays = {name: data[name] for name in _ARRAYS}
    except (KeyError, ValueError, EOFError, zipfile.BadZipFile) as exc:
        raise ValueError(f"{path.name} is not a kltn model file") from exc
    if meta.get("format_version") != FORMAT_VERSION:
        raise ValueError(f"{path.name}: unsupported model format")
    names = FEATURE_SETS.get(meta.get("feature_set"), []) + EXTRA
    if meta.get("feature_schema") != FEATURE_SCHEMA_VERSION or meta.get("feature_names") != names:
        raise ValueError(f"{path.name} was trained on other features; export the model again")
    nodes = len(arrays["value"])
    if any(len(arrays[name]) != nodes for name in _ARRAYS[1:]) or not len(arrays["roots"]) or any(
            arrays[name].min() < -1 or arrays[name].max() >= nodes
            for name in ("roots", "left", "right")) or not (
            0 <= arrays["feature"].min() and arrays["feature"].max() < len(names)):
        raise ValueError(f"{path.name} is damaged")
    return Forest(meta=meta, **arrays)
