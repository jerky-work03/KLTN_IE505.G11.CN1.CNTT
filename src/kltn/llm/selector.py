"""Deterministic file selector and token limit shared by every LLM prompt strategy.

Zero-shot, few-shot and static-evidence prompts must see the same package context, so the
choice of files lives here and not in the prompt templates. The selector works only on an
``ArchiveContent`` already read in memory by ``kltn.data.archive``: it never executes code,
and it never uses a label, a source warning, a detector result or the archive file name.

Order of preference (ties broken by directory depth, then path, so the result does not depend
on the order of the archive members):
  0. the package manifest (npm ``package.json``; PyPI ``setup.py``, ``setup.cfg``,
     ``pyproject.toml``) at the package root;
  1. entry points: npm install-hook targets, ``main`` and ``bin``; PyPI top-level
     ``__init__.py``;
  2. all other code files;
  3. code under test, docs, example or vendored directories (kept, but last, because
     attackers can hide code there).

Everything dropped or shortened is recorded, so coverage can be reported.
Default limits are placeholders until the pilot (task #41) fixes them.
"""

from __future__ import annotations

import hashlib
import json
import math
import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from kltn.data.archive import ArchiveContent, ArchiveFile
from kltn.features.extractor import CODE_EXT

SELECTOR_VERSION = "1"

_MANIFESTS = {"npm": ("package.json",), "pypi": ("setup.py", "setup.cfg", "pyproject.toml")}
_INSTALL_HOOKS = ("preinstall", "install", "postinstall")
_LOW_PRIORITY_DIRS = frozenset({"test", "tests", "__tests__", "spec", "docs", "doc",
                                "example", "examples", "node_modules", "vendor"})
_LOCKFILES = frozenset({"package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
                        "pnpm-lock.yaml", "poetry.lock", "pipfile.lock"})
_SCRIPT_PATH = re.compile(r"[\w@./-]+\.(?:js|mjs|cjs|ts|py|sh|ps1|bat|cmd)\b")


def estimate_tokens(text: str) -> int:
    """Conservative, provider-neutral estimate: one token per three UTF-8 bytes.

    Source code averages three to four characters per token, so this over-counts a little.
    Pass a provider tokenizer as ``count_tokens`` once the model is chosen.
    """
    return math.ceil(len(text.encode("utf-8")) / 3)


@dataclass(frozen=True)
class SelectorConfig:
    max_tokens: int = 12000  # whole context sent for one package
    max_file_tokens: int = 4000  # one file, before the remaining budget is applied
    min_file_tokens: int = 100  # a file with less room than this is omitted, not cut to a stub
    max_line_chars: int = 2000  # longer lines (minified or encoded payloads) are cut

    def __post_init__(self) -> None:
        if self.max_tokens <= 0 or self.max_file_tokens <= 0:
            raise ValueError("token limits must be positive")
        if not 0 < self.min_file_tokens <= self.max_file_tokens:
            raise ValueError("min_file_tokens must be between 1 and max_file_tokens")
        if self.max_line_chars < 80:
            raise ValueError("max_line_chars must be at least 80")


@dataclass(frozen=True)
class SelectedFile:
    path: str
    text: str
    tokens: int
    tier: int
    original_bytes: int
    truncated: bool


@dataclass
class Selection:
    files: list[SelectedFile]
    omitted: list[tuple[str, str]]  # (path, reason)
    budget_tokens: int
    selector_version: str = SELECTOR_VERSION
    archive_truncated: bool = False
    archive_error: bool = False
    archive_skipped: int = 0
    candidate_bytes: int = field(default=0)

    @property
    def total_tokens(self) -> int:
        return sum(item.tokens for item in self.files)

    @property
    def coverage(self) -> float:
        """Share of candidate code bytes that reached the prompt (1.0 when none exist)."""
        if not self.candidate_bytes:
            return 1.0
        kept = sum(len(item.text.encode("utf-8")) for item in self.files)
        return min(1.0, kept / self.candidate_bytes)

    @property
    def digest(self) -> str:
        """Stable hash of what the model will see; use it in cache keys and logs."""
        payload = json.dumps([self.selector_version, [[f.path, f.text] for f in self.files]],
                             ensure_ascii=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def select_files(content: ArchiveContent, ecosystem: str,
                 config: SelectorConfig | None = None,
                 count_tokens: Callable[[str], int] = estimate_tokens) -> Selection:
    """Choose and shorten files for one package under the token budget."""
    config = config or SelectorConfig()
    manifests = _MANIFESTS.get(ecosystem)
    if manifests is None:
        raise ValueError(f"unsupported ecosystem {ecosystem!r}")

    omitted: list[tuple[str, str]] = []
    candidates: list[ArchiveFile] = []
    for item in content.files:
        reason = _exclusion(item, manifests)
        if reason:
            omitted.append((item.path, reason))
        else:
            candidates.append(item)

    entry_points = _entry_points(content, ecosystem, {item.path for item in candidates})
    ordered = sorted(candidates, key=lambda f: (_tier(f.path, manifests, entry_points),
                                                f.path.count("/"), f.path))
    selection = Selection(files=[], omitted=omitted, budget_tokens=config.max_tokens,
                          archive_truncated=content.truncated, archive_error=bool(content.error),
                          archive_skipped=len(content.skipped),
                          candidate_bytes=sum(item.size for item in candidates))

    remaining = config.max_tokens
    for item in ordered:
        allowed = min(config.max_file_tokens, remaining)
        if allowed < config.min_file_tokens:
            selection.omitted.append((item.path, "budget"))
            continue
        text, truncated = _fit(_cap_lines(item.text() or "", config.max_line_chars),
                               allowed, count_tokens)
        tokens = count_tokens(text)
        remaining -= tokens
        selection.files.append(SelectedFile(
            path=item.path, text=text, tokens=tokens,
            tier=_tier(item.path, manifests, entry_points), original_bytes=item.size,
            truncated=truncated))
    return selection


def _exclusion(item: ArchiveFile, manifests: tuple[str, ...]) -> str | None:
    name = item.path.rsplit("/", 1)[-1]
    if name.lower() in _LOCKFILES:
        return "lockfile"
    if item.path not in manifests and not item.path.lower().endswith(CODE_EXT):
        return "not_code"
    text = item.text()
    if text is None:
        return "binary_or_unread"
    if not text.strip():
        return "empty"
    return None


def _tier(path: str, manifests: tuple[str, ...], entry_points: set[str]) -> int:
    if path in manifests:
        return 0
    if path in entry_points:
        return 1
    if any(part in _LOW_PRIORITY_DIRS for part in path.split("/")[:-1]):
        return 3
    return 2


def _entry_points(content: ArchiveContent, ecosystem: str, available: set[str]) -> set[str]:
    if ecosystem == "pypi":
        return {path for path in available
                if path == "__init__.py"
                or (path.endswith("/__init__.py") and path.count("/") == 1)}
    manifest = content.get("package.json")
    text = manifest.text() if manifest else None
    try:
        data = json.loads(text) if text else {}
    except ValueError:
        return set()
    if not isinstance(data, dict):
        return set()
    wanted: list[str] = []
    main = data.get("main")
    if isinstance(main, str):
        wanted.append(main)
    bin_field = data.get("bin")
    if isinstance(bin_field, str):
        wanted.append(bin_field)
    elif isinstance(bin_field, dict):
        wanted.extend(value for value in bin_field.values() if isinstance(value, str))
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook in _INSTALL_HOOKS:
            command = scripts.get(hook)
            if isinstance(command, str):
                wanted.extend(_SCRIPT_PATH.findall(command))
    found: set[str] = set()
    for raw in wanted:
        path = posixpath.normpath(re.sub(r"^(\./)+", "", raw))
        for candidate in (path, path + ".js"):
            if candidate in available and not candidate.startswith(".."):
                found.add(candidate)
    return found


def _cap_lines(text: str, max_chars: int) -> str:
    lines = text.splitlines()
    if all(len(line) <= max_chars for line in lines):
        return text
    return "\n".join(line if len(line) <= max_chars
                     else f"{line[:max_chars]}...[+{len(line) - max_chars} chars]"
                     for line in lines)


def _fit(text: str, max_tokens: int, count: Callable[[str], int]) -> tuple[str, bool]:
    """Keep the start and the end of a file that is too long; mark what was left out."""
    if count(text) <= max_tokens:
        return text, False
    limit = len(text)
    while limit >= 32:
        limit = int(limit * 0.9)
        head, tail = text[: int(limit * 0.7)], text[len(text) - int(limit * 0.3):]
        cut = len(text) - len(head) - len(tail)
        candidate = f"{head}\n[... {cut} characters omitted ...]\n{tail}"
        if count(candidate) <= max_tokens:
            return candidate, True
    return "[... file omitted: too long for the token budget ...]", True
