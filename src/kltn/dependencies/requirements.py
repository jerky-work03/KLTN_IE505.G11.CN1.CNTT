"""Read exact PyPI pins from requirements.txt."""

import re

# Supported declaration: a distribution name plus a single PEP 440 exact version.
_PIN = re.compile(
    r"""
    (?P<package>[A-Z0-9](?:[A-Z0-9._-]*[A-Z0-9])?) \s* == \s*
    (?P<version>
        v? (?:[0-9]+!)? [0-9]+(?:\.[0-9]+)*
        (?:[-_.]?(?:alpha|beta|preview|pre|rc|a|b|c)[-_.]?[0-9]*)?
        (?:-[0-9]+|[-_.]?(?:post|rev|r)[-_.]?[0-9]*)?
        (?:[-_.]?dev[-_.]?[0-9]*)?
        (?:\+[A-Z0-9]+(?:[-_.][A-Z0-9]+)*)?
    )
    """,
    re.VERBOSE | re.IGNORECASE | re.ASCII,
)
_COMMENT = re.compile(r"\s+#")


def parse_requirements(text: str) -> list[dict[str, str | int]]:
    dependencies: list[dict[str, str | int]] = []
    continuation: list[str] = []
    start = 0
    for line, raw in enumerate(text.splitlines(), 1):
        declaration = raw.strip()
        if continuation:
            continuation.append(raw)
            if not declaration.endswith("\\"):
                dependencies.append(_unsupported(start, "\n".join(continuation)))
                continuation.clear()
            continue
        if not declaration or declaration.startswith("#"):
            continue
        if declaration.endswith("\\"):
            start = line
            continuation.append(raw)
            continue
        pin = _PIN.fullmatch(_COMMENT.split(declaration, maxsplit=1)[0].rstrip())
        if pin is None:
            dependencies.append(_unsupported(line, raw))
        else:
            dependencies.append(
                {"ecosystem": "pypi", "line": line, **pin.groupdict(), "status": "parsed"}
            )
    if continuation:
        dependencies.append(_unsupported(start, "\n".join(continuation)))
    return dependencies


def _unsupported(line: int, declaration: str) -> dict[str, str | int]:
    return {
        "ecosystem": "pypi",
        "line": line,
        "declaration": declaration,
        "status": "unsupported",
        "reason": "Expected a single name==version declaration.",
    }
