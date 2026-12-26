"""Bounded, pre-registered obfuscation transforms and paired evaluation (T55).

The robustness question (RQ4): how far does source-level obfuscation of malicious packages
degrade each detector? The design is fixed before any sample is transformed, following the
plan (Ke_hoach_KLTN.md, section 3.5):

- A small, pre-registered set of transforms, chosen for npm (JavaScript) and PyPI (Python).
- Every transform must preserve behaviour. The rationale is recorded per transform, and the
  rewritten source is syntax-checked when a checker exists (Python: ``ast``; JavaScript has no
  parser in this project, so equivalence is argued by construction and recorded as such).
- Samples are never executed. Transforms rewrite the text already read in memory by
  ``kltn.data.archive``; a package is a new in-memory archive, compared to its original.
- The transforms attack the signals the static detectors rely on, not the behaviour:
    * ``string_split``  breaks a flagged literal into ``"a" + "b"`` pieces;
    * ``string_escape`` rewrites a flagged literal with ``\\xHH`` character escapes;
    * ``call_indirection`` dispatches a flagged API call indirectly (Python ``getattr``;
      JavaScript computed member access).
  ``string_split`` and ``string_escape`` are kept distinct on purpose: a detector that
  normalises escape sequences survives the second but not the first, which the comparison
  measures.

What this module does NOT do: it does not run GuardDog, the ML model or the LLM. It produces
the transformed packages and the paired bookkeeping; the existing runners score them, and
``evasion_summary`` turns before/after predictions into the reported numbers.

Evaluation metric (plan 3.5): the obfuscation set is malicious-only, so it reports recall
before and after and the evasion rate - the share of packages a method detected before the
transform and missed after it. Precision/FPR are not reported here because there is no matched
benign set; a transform is only applied to a package a method already flagged.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field

from kltn.data.archive import ArchiveContent, ArchiveFile

OBFUSCATION_VERSION = "1"

_JS_EXT = (".js", ".mjs", ".cjs", ".jsx", ".ts")
_PY_EXT = (".py", ".pyw")

# Substrings that mark a string literal as worth hiding. They mirror the literal-based signals
# of the static extractor and GuardDog's string rules: suspicious hosts, sensitive paths, URL
# schemes and dangerous keyword strings. Matched case-insensitively against the literal body.
SIGNAL_SUBSTRINGS: tuple[str, ...] = (
    "http://", "https://", "pastebin.com", "discordapp.com/api/webhooks",
    "discord.com/api/webhooks", "ngrok", "transfer.sh", "bit.ly/", "oast.",
    "interact.sh", "burpcollaborator.net", "pipedream.net", "webhook.site", "requestbin",
    "dropbox.com/s/",
    ".ssh", "id_rsa", ".npmrc", ".pypirc", ".aws/credentials", "/etc/passwd", "/etc/shadow",
    ".bash_history", "login data", "local state", ".gitconfig", "wallet.dat",
    "child_process", "subprocess", "powershell", "/bin/sh", "/bin/bash", "cmd.exe",
    "base64", "curl ", "wget ",
)

# ``module.attr(`` calls whose attribute name is enough to flag the call. ``call_indirection``
# rewrites the call so the method name no longer appears next to a ``(`` or a dotted module.
_DANGEROUS_ATTRS_PY: frozenset[str] = frozenset({
    "system", "popen", "Popen", "run", "call", "check_output", "check_call",
    "b64decode", "b85decode", "b32decode", "b16decode", "standard_b64decode",
    "import_module", "decode",
})
_DANGEROUS_ATTRS_JS: frozenset[str] = frozenset({
    "execSync", "exec", "spawn", "spawnSync", "execFile", "execFileSync",
})

_CHUNK = 3  # max characters per piece when splitting a literal
_NAME = r"[A-Za-z_$][\w$]*"


@dataclass
class Change:
    """One rewrite site, with short before/after snippets for the audit trail."""

    transform: str
    path: str
    line: int  # 1-based
    before: str
    after: str


@dataclass
class FileResult:
    """The transformed text of one file and how it was checked."""

    path: str
    language: str
    changes: list[Change] = field(default_factory=list)
    syntax_checked: bool = False  # whether a parser confirmed the result
    syntax_ok: bool | None = None  # None when no checker exists for the language
    reverted: bool = False  # True when a failed syntax check made us keep the original


@dataclass
class ObfuscatedArchive:
    """A transformed package: new files plus the per-file record."""

    transform: str
    ecosystem: str
    files: list[ArchiveFile]
    results: list[FileResult]

    @property
    def change_count(self) -> int:
        return sum(len(r.changes) for r in self.results)

    @property
    def changed_files(self) -> int:
        return sum(1 for r in self.results if r.changes and not r.reverted)


def language_of(path: str) -> str | None:
    """``"js"``, ``"py"`` or None for a path, by extension only."""
    lower = path.lower()
    if lower.endswith(_JS_EXT):
        return "js"
    if lower.endswith(_PY_EXT):
        return "py"
    return None


# --- string-literal scanning ------------------------------------------------------------------
# A small scanner that yields only "simple" literals: no backslash, no newline, no template
# interpolation. Splitting or escaping a simple literal cannot change its value, which is what
# makes the two string transforms behaviour-preserving without a full parser.

@dataclass(frozen=True)
class _Literal:
    start: int  # index of the opening quote in the text
    end: int  # index just past the closing quote
    quote: str
    body: str  # the characters between the quotes


def _skip_string(text: str, start: int, quote: str, triple: bool) -> int:
    """Index just past a string that opens at ``start``, honouring escapes and triple quotes."""
    n = len(text)
    if triple:
        close = text.find(quote * 3, start + 3)
        return n if close < 0 else close + 3
    j = start + 1
    while j < n:
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == quote:
            return j + 1
        if text[j] == "\n":  # unterminated single-line string
            return j
        j += 1
    return n


def _iter_literals(text: str, language: str) -> Iterable[_Literal]:
    """Yield only *simple* literals: not prefixed (f/b/r/u), not triple-quoted, no backslash,
    no newline, no template interpolation. Their value cannot change under split/escape, which
    is what makes those two transforms behaviour-preserving without a full parser."""
    quotes = "'\"`" if language == "js" else "'\""
    line_comment = "//" if language == "js" else "#"
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if text.startswith(line_comment, i):
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
            continue
        if language == "js" and text.startswith("/*", i):
            close = text.find("*/", i + 2)
            i = n if close < 0 else close + 2
            continue
        if ch in quotes:
            prefixed = i > 0 and (text[i - 1].isalnum() or text[i - 1] in "_$")
            triple = text[i:i + 3] in ('"""', "'''")
            end = _skip_string(text, i, ch, triple)
            if not prefixed and not triple and end > i + 1 and text[end - 1] == ch:
                body = text[i + 1 : end - 1]
                if body and "\\" not in body and "\n" not in body \
                        and not (ch == "`" and "${" in body):
                    yield _Literal(i, end, ch, body)
            i = end
            continue
        i += 1


def _mask_noncode(text: str, language: str) -> str:
    """Return ``text`` with every string and comment blanked to spaces (newlines kept).

    Indices and length are preserved, so a regex run on the mask matches only real code and its
    spans map straight back onto the original text."""
    quotes = "'\"`" if language == "js" else "'\""
    line_comment = "//" if language == "js" else "#"
    out = list(text)

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, len(out))):
            if out[k] != "\n":
                out[k] = " "

    i, n = 0, len(text)
    while i < n:
        if text.startswith(line_comment, i):
            nl = text.find("\n", i)
            end = n if nl < 0 else nl
            blank(i, end)
            i = end
            continue
        if language == "js" and text.startswith("/*", i):
            close = text.find("*/", i + 2)
            end = n if close < 0 else close + 2
            blank(i, end)
            i = end
            continue
        ch = text[i]
        if ch in quotes:
            triple = text[i:i + 3] in ('"""', "'''")
            end = _skip_string(text, i, ch, triple)
            blank(i, end)
            i = end
            continue
        i += 1
    return "".join(out)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _targeted(body: str) -> bool:
    low = body.lower()
    return any(sub in low for sub in SIGNAL_SUBSTRINGS)


def _snippet(value: str, width: int = 50) -> str:
    value = value.replace("\n", " ")
    return value if len(value) <= width else value[: width - 3] + "..."


# --- transforms -------------------------------------------------------------------------------
# Each transform returns (new_text, changes). They only ever rewrite targeted sites and leave
# everything else byte-for-byte unchanged, so an empty change list means the file is untouched.

def _split_literal(lit: _Literal) -> str:
    q = lit.quote if lit.quote in "'\"" else '"'  # concatenate with a plain quote
    pieces = [lit.body[k : k + _CHUNK] for k in range(0, len(lit.body), _CHUNK)] or [""]
    return "(" + " + ".join(f"{q}{p}{q}" for p in pieces) + ")"


def _escape_literal(lit: _Literal) -> str:
    q = lit.quote if lit.quote in "'\"" else '"'
    out = []
    for ch in lit.body:
        code = ord(ch)
        out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
    return q + "".join(out) + q


def _rewrite_literals(text: str, language: str, transform: str,
                      render: Callable[[_Literal], str], max_sites: int) -> tuple[str, list[Change]]:
    literals = [lit for lit in _iter_literals(text, language) if _targeted(lit.body)]
    literals = literals[:max_sites]
    changes: list[Change] = []
    out, cursor = [], 0
    for lit in literals:
        out.append(text[cursor : lit.start])
        replacement = render(lit)
        out.append(replacement)
        cursor = lit.end
        changes.append(Change(transform, "", _line_of(text, lit.start),
                              _snippet(text[lit.start : lit.end]), _snippet(replacement)))
    out.append(text[cursor:])
    return "".join(out), changes


def transform_string_split(text: str, language: str, max_sites: int) -> tuple[str, list[Change]]:
    """Break each flagged literal into a parenthesised concatenation of short pieces."""
    return _rewrite_literals(text, language, "string_split", _split_literal, max_sites)


def transform_string_escape(text: str, language: str, max_sites: int) -> tuple[str, list[Change]]:
    """Rewrite each flagged literal with ``\\xHH`` / ``\\uHHHH`` character escapes."""
    return _rewrite_literals(text, language, "string_escape", _escape_literal, max_sites)


def transform_call_indirection(text: str, language: str,
                               max_sites: int) -> tuple[str, list[Change]]:
    """Dispatch a flagged ``module.attr(`` call indirectly so the pair no longer matches.

    Python: ``mod.attr(`` becomes ``getattr(mod, "attr")(`` - the same attribute lookup on the
    same object. JavaScript: ``obj.attr(`` becomes ``obj["attr"](`` - the same member access.
    Only attribute names on a known dangerous list are rewritten, and only when the object is a
    bare identifier, which keeps the rewrite local and behaviour-preserving.
    """
    attrs = _DANGEROUS_ATTRS_PY if language == "py" else _DANGEROUS_ATTRS_JS
    pattern = re.compile(rf"(?<![\w$.])({_NAME})\.({_NAME})(\s*)\(")
    masked = _mask_noncode(text, language)  # match only real code, never strings or comments
    changes: list[Change] = []
    out, cursor = [], 0
    for match in pattern.finditer(masked):
        obj, attr, gap = match.group(1), match.group(2), match.group(3)
        if len(changes) >= max_sites or attr not in attrs:
            continue
        new = f'getattr({obj}, "{attr}"){gap}(' if language == "py" else f'{obj}["{attr}"]{gap}('
        out.append(text[cursor : match.start()])
        out.append(new)
        cursor = match.end()
        changes.append(Change("call_indirection", "", _line_of(text, match.start()),
                              _snippet(match.group(0)), _snippet(new)))
    out.append(text[cursor:])
    return "".join(out), changes


TRANSFORM_FUNCS = {
    "string_split": transform_string_split,
    "string_escape": transform_string_escape,
    "call_indirection": transform_call_indirection,
}


@dataclass(frozen=True)
class TransformSpec:
    transform_id: str
    languages: tuple[str, ...]
    rationale: str


TRANSFORMS: dict[str, TransformSpec] = {
    "string_split": TransformSpec(
        "string_split", ("js", "py"),
        "Concatenation of adjacent string literals has the same value, so a flagged host, path "
        "or keyword string no longer appears as one substring."),
    "string_escape": TransformSpec(
        "string_escape", ("js", "py"),
        "A character escape denotes the same character, so the literal keeps its value while the "
        "flagged substring disappears from the source text."),
    "call_indirection": TransformSpec(
        "call_indirection", ("js", "py"),
        "getattr on the same object (Python) and computed member access (JavaScript) call the "
        "same function, so a flagged API call no longer appears as ``name.attr(``."),
}
PRE_REGISTERED: tuple[str, ...] = ("string_split", "string_escape", "call_indirection")


def syntax_check(text: str, language: str) -> tuple[bool, bool]:
    """Return (checked, ok). Python is parsed with ``ast``; JavaScript has no checker here."""
    if language == "py":
        try:
            ast.parse(text)
        except SyntaxError:
            return True, False
        return True, True
    return False, True  # no JS parser; equivalence argued by construction in each transform


def transform_file(text: str, language: str, transform_id: str,
                   max_sites: int) -> tuple[str, FileResult]:
    """Apply one transform to one file, reverting it if a syntax check then fails."""
    result = FileResult(path="", language=language)
    new_text, changes = TRANSFORM_FUNCS[transform_id](text, language, max_sites)
    if not changes:
        return text, result
    checked, ok = syntax_check(new_text, language)
    result.syntax_checked = checked
    result.syntax_ok = ok if checked else None
    if checked and not ok:
        result.reverted = True
        return text, result  # keep the original: a transform must never break validity
    for change in changes:
        result.changes.append(change)
    return new_text, result


def transform_archive(content: ArchiveContent, ecosystem: str, transform_id: str,
                      max_sites_per_file: int = 8, max_files: int = 50) -> ObfuscatedArchive:
    """Apply one transform to a package's code files, returning a new in-memory archive."""
    if transform_id not in TRANSFORM_FUNCS:
        raise ValueError(f"unknown transform {transform_id!r}")
    files: list[ArchiveFile] = []
    results: list[FileResult] = []
    touched = 0
    for af in content.files:
        language = language_of(af.path)
        text = af.text() if language else None
        if text is None or touched >= max_files:
            files.append(af)
            continue
        new_text, result = transform_file(text, language, transform_id, max_sites_per_file)
        result.path = af.path
        for change in result.changes:
            change.path = af.path
        if result.changes:
            touched += 1
            data = new_text.encode("utf-8")
            files.append(ArchiveFile(path=af.path, size=len(data), data=data))
        else:
            files.append(af)
        results.append(result)
    return ObfuscatedArchive(transform_id, ecosystem, files, results)


# --- paired evaluation ------------------------------------------------------------------------

@dataclass(frozen=True)
class Pairing:
    """One method's verdict on a package before and after a transform.

    ``None`` means the method had no usable verdict (scan error, no prediction): on malicious
    samples that counts as missed, never as benign, matching the comparison convention.
    """

    sample_id: str
    method: str
    transform: str
    detected_before: bool
    detected_after: bool


def evasion_summary(pairings: Sequence[Pairing]) -> list[dict]:
    """Per (method, transform): base count, recall before/after and the evasion rate.

    The base is the packages the method detected before the transform; the evasion rate is the
    share of that base it misses after. ``recall_before`` and ``recall_after`` are over every
    paired malicious package, so a method that detects nothing has an undefined (``None``) rate
    rather than a misleading zero.
    """
    groups: dict[tuple[str, str], list[Pairing]] = {}
    for p in pairings:
        groups.setdefault((p.method, p.transform), []).append(p)
    rows = []
    for (method, transform), items in sorted(groups.items()):
        total = len(items)
        before = [p for p in items if p.detected_before]
        evaded = [p for p in before if not p.detected_after]
        after = [p for p in items if p.detected_after]
        rows.append({
            "method": method,
            "transform": transform,
            "samples": total,
            "detected_before": len(before),
            "detected_after": len(after),
            "evaded": len(evaded),
            "evasion_rate": round(len(evaded) / len(before), 4) if before else None,
            "recall_before": round(len(before) / total, 4) if total else None,
            "recall_after": round(len(after) / total, 4) if total else None,
        })
    return rows
