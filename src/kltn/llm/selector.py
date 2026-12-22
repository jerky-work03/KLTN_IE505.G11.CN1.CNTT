"""Deterministic file selector and token limit shared by every LLM prompt strategy.

Zero-shot, few-shot and static-evidence prompts must see the same package context, so the
choice of files lives here and not in the prompt templates. The selector works only on an
``ArchiveContent`` already read in memory by ``kltn.data.archive``: it never executes code,
and it never uses a label, a source warning, a detector result or the archive file name.

Order of preference:
  0. the package manifest (npm ``package.json``; PyPI ``setup.py``, ``setup.cfg``,
     ``pyproject.toml``) at the package root;
  1. entry points: npm install-hook targets, ``main`` and ``bin``; PyPI top-level
     ``__init__.py``;
  2. other files with suspicious code signals, strongest first, wherever they are;
  3. all other code files;
  4. code under test, docs, example or vendored directories without any signal.
Ties are broken by directory depth, then path, so the result does not depend on the order of the
archive members.

Signals are the pattern groups of the static extractor, matched on each file separately. The
extractor's own evidence list is not used: it keeps five hits per feature for the whole package,
which the legitimate files of a large package use up. A file that is too long keeps its start and
the lines around its strongest signals. The prompt never says why a file or line was chosen, but
the choice itself carries static information, for zero-shot prompts too.

Everything dropped or shortened is recorded, so coverage can be reported.
Default limits are placeholders until the pilot (task #41) fixes them.
"""

from __future__ import annotations

import hashlib
import json
import math
import posixpath
import re
from bisect import bisect_right
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from kltn.data.archive import ArchiveContent, ArchiveFile
from kltn.features.extractor import BASE64_RE, CODE_EXT, HEX_RE, PATTERNS

SELECTOR_VERSION = "2"

_MANIFESTS = {"npm": ("package.json",), "pypi": ("setup.py", "setup.cfg", "pyproject.toml")}
_INSTALL_HOOKS = ("preinstall", "install", "postinstall")
_LOW_PRIORITY_DIRS = frozenset({"test", "tests", "__tests__", "spec", "docs", "doc",
                                "example", "examples", "node_modules", "vendor"})
_LOCKFILES = frozenset({"package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
                        "pnpm-lock.yaml", "poetry.lock", "pipfile.lock"})
_SCRIPT_PATH = re.compile(r"[\w@./-]+\.(?:js|mjs|cjs|ts|py|sh|ps1|bat|cmd)\b")

# Fixed before measuring: 3 = rarely legitimate, 2 = runs or hides code, 1 = common in any package.
_SIGNAL_WEIGHTS = {"n_suspicious_hosts": 3, "n_sensitive_paths": 3, "n_process_exec": 2,
                   "n_dynamic_eval": 2, "n_decode_calls": 2, "n_network": 1, "n_env_access": 1}
_SIGNALS = [(name, weight, [re.compile(p) for p in PATTERNS[name]])
            for name, weight in _SIGNAL_WEIGHTS.items()]
_ENCODED_WEIGHT, _ENCODED_CHARS = 2, 80
_HEAD_SHARE = 0.3  # part of a shortened file kept from its start
_CONTEXT_LINES = 8  # lines kept before and after a signal in a shortened file


@dataclass(frozen=True)
class Signal:
    name: str
    weight: int
    line: int  # 0-based
    column: int


def find_signals(text: str) -> list[Signal]:
    """First hit of each signal on each line, in line order. Only reads the text."""
    starts = [0]
    for line in text.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    found: dict[tuple[int, str], Signal] = {}

    def add(name: str, weight: int, position: int) -> None:
        line = bisect_right(starts, position) - 1
        signal = Signal(name, weight, line, position - starts[line])
        known = found.get((line, name))
        if known is None or signal.column < known.column:
            found[line, name] = signal

    for name, weight, patterns in _SIGNALS:
        for pattern in patterns:
            for match in pattern.finditer(text):
                add(name, weight, match.start())
    for match in BASE64_RE.finditer(text):
        if len(match.group(0)) >= _ENCODED_CHARS:
            add("encoded", _ENCODED_WEIGHT, match.start())
    for match in HEX_RE.finditer(text):
        add("encoded", _ENCODED_WEIGHT, match.start())
    return [found[key] for key in sorted(found)]


def signal_score(signals: Sequence[Signal]) -> int:
    """Sum over the kinds of signal present, so a long file does not win by repetition."""
    return sum({s.name: s.weight for s in signals}.values())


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
    signals = {item.path: find_signals(item.text() or "") for item in candidates}
    scores = {path: signal_score(found) for path, found in signals.items()}
    tiers = {item.path: _tier(item.path, manifests, entry_points, scores[item.path])
             for item in candidates}
    ordered = sorted(candidates, key=lambda f: (
        tiers[f.path], -scores[f.path] if tiers[f.path] == 2 else 0, f.path.count("/"), f.path))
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
        lines = _cap_lines(item.text() or "", config.max_line_chars, signals[item.path])
        text, truncated = _fit(lines, allowed, count_tokens, signals[item.path])
        tokens = count_tokens(text)
        remaining -= tokens
        selection.files.append(SelectedFile(
            path=item.path, text=text, tokens=tokens,
            tier=tiers[item.path], original_bytes=item.size,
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


def _tier(path: str, manifests: tuple[str, ...], entry_points: set[str], score: int) -> int:
    if path in manifests:
        return 0
    if path in entry_points:
        return 1
    if score:
        return 2
    if any(part in _LOW_PRIORITY_DIRS for part in path.split("/")[:-1]):
        return 4
    return 3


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


def _cap_lines(text: str, max_chars: int, signals: Sequence[Signal] = ()) -> str:
    """Cut long lines, keeping the strongest signal: payloads hide behind long padding."""
    lines = text.splitlines()
    if all(len(line) <= max_chars for line in lines):
        return text
    strongest: dict[int, Signal] = {}
    for signal in signals:
        kept = strongest.get(signal.line)
        if kept is None or signal.weight > kept.weight:
            strongest[signal.line] = signal
    out = []
    for number, line in enumerate(lines):
        signal = strongest.get(number)
        if len(line) <= max_chars:
            out.append(line)
        elif signal is None or signal.column < max_chars // 2:
            out.append(f"{line[:max_chars]}...[+{len(line) - max_chars} chars]")
        else:
            head, room = max_chars // 4, max_chars - max_chars // 4
            start = max(head, signal.column - room // 4)
            part = line[start:start + room]
            after = len(line) - start - len(part)
            out.append(f"{line[:head]}...[+{start - head} chars]...{part}"
                       + (f"...[+{after} chars]" if after else ""))
    return "\n".join(out)


def _fit(text: str, max_tokens: int, count: Callable[[str], int],
         signals: Sequence[Signal] = ()) -> tuple[str, bool]:
    """Shorten a file that is too long and mark what was left out.

    With signals: the start of the file and the lines around the strongest signals. Without:
    the start and the end.
    """
    if count(text) <= max_tokens:
        return text, False
    if signals:
        focused = _fit_signals(text.splitlines(), max_tokens, count, signals)
        if focused is not None:
            return focused, True
    limit = len(text)
    while limit >= 32:
        limit = int(limit * 0.9)
        head, tail = text[: int(limit * 0.7)], text[len(text) - int(limit * 0.3):]
        cut = len(text) - len(head) - len(tail)
        candidate = f"{head}\n[... {cut} characters omitted ...]\n{tail}"
        if count(candidate) <= max_tokens:
            return candidate, True
    return "[... file omitted: too long for the token budget ...]", True


def _fit_signals(lines: list[str], max_tokens: int, count: Callable[[str], int],
                 signals: Sequence[Signal]) -> str | None:
    cost = [count(line + "\n") for line in lines]
    gap = count("[... lines 100000-100000 omitted ...]\n")
    keep: set[int] = set()
    used = gap

    def add(numbers: Sequence[int], limit: float) -> bool:
        nonlocal used
        new = [n for n in numbers if 0 <= n < len(lines) and n not in keep]
        extra = sum(cost[n] for n in new) + gap
        if not new or used + extra > limit:
            return False
        keep.update(new)
        used += extra
        return True

    head = 0
    while head < len(lines) and used + cost[head] <= max_tokens * _HEAD_SHARE:
        keep.add(head)
        used += cost[head]
        head += 1
    # One place per kind of signal first, so that repeated hits do not crowd out the others.
    seen: dict[str, int] = {}
    ranked = []
    for signal in signals:
        ranked.append((seen.get(signal.name, 0), -signal.weight, signal.line))
        seen[signal.name] = seen.get(signal.name, 0) + 1
    shown = False
    for _, _, line in sorted(ranked):
        if line in keep:
            shown = True
            continue
        around = range(line - _CONTEXT_LINES, line + _CONTEXT_LINES + 1)
        shown |= add(around, max_tokens) or add([line], max_tokens)
    if not shown:
        return None
    while head < len(lines) and (head in keep or used + cost[head] <= max_tokens):
        if head not in keep:
            keep.add(head)
            used += cost[head]
        head += 1

    out, previous = [], -1
    for number in [*sorted(keep), len(lines)]:
        if number > previous + 1:
            out.append(f"[... lines {previous + 2}-{number} omitted ...]")
        if number < len(lines):
            out.append(lines[number])
        previous = number
    text = "\n".join(out)
    return text if count(text) <= max_tokens else None
