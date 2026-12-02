"""Static feature extraction for npm and PyPI archives.

Chi doc noi dung (qua kltn.data.archive), khong chay ma. Moi goi -> mot dict gom:
  - cac dac trung so (ten trong kltn.features.schema.FEATURE_NAMES)
  - co thieu du lieu (archive loi, rong, bi cat ngan)
  - danh sach file da quet / bo qua
  - bang chung (evidence): dac trung nao khop o file nao, dong nao
Khong dua nhan, duong dan chua nhan hay ket luan doc hai vao dac trung.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field

from kltn.data.archive import ArchiveContent
from kltn.features.schema import FEATURE_NAMES, FEATURE_SCHEMA_VERSION

CODE_EXT = (".js", ".mjs", ".cjs", ".ts", ".jsx", ".py", ".pyw", ".sh", ".ps1", ".bat", ".cmd")
MAX_EVIDENCE_PER_FEATURE = 5
MINIFIED_LINE = 1000

# Moi muc: ten dac trung -> cac bieu thuc chinh quy (JS va Python dung chung).
# Moi luong tu deu co gioi han tren ({0,20}, {0,200}) de tranh thoi gian chay bung no
# tren dong minified rat dai.
PATTERNS: dict[str, list[str]] = {
    "n_process_exec": [
        r"\bchild_process\b", r"\bexecSync\s{0,20}\(", r"\bspawn(Sync)?\s{0,20}\(", r"\bexecFile\s{0,20}\(",
        r"\bsubprocess\.", r"\bos\.system\s{0,20}\(", r"\bos\.popen\s{0,20}\(", r"\bPopen\s{0,20}\(",
        r"\bpowershell\b", r"\bcmd(\.exe)?\s{1,20}/c\b", r"/bin/(ba)?sh\b",
    ],
    "n_dynamic_eval": [
        r"\beval\s{0,20}\(", r"\bnew\s{1,20}Function\s{0,20}\(", r"\bFunction\.constructor\b",
        r"(?<![\w.])exec\s{0,20}\(", r"(?<![\w.])compile\s{0,20}\(", r"\b__import__\s{0,20}\(",
        r"\bimportlib\.import_module\s{0,20}\(", r"\bvm\.runIn\w*\(",
    ],
    "n_network": [
        r"require\(\s{0,20}['\"](https?|net|dgram|tls)['\"]\s{0,20}\)", r"\bfetch\s{0,20}\(", r"\baxios\b",
        r"\bXMLHttpRequest\b", r"\burllib(\.request|2)?\b", r"\brequests\.(get|post|put)\s{0,20}\(",
        r"\bsocket\.(socket|create_connection)\b", r"\bhttp\.client\b", r"\baiohttp\b",
        r"\bInvoke-WebRequest\b", r"\bInvoke-RestMethod\b", r"\b(curl|wget)\s",
        r"\bhttps?\.(get|request)\s{0,20}\(",
    ],
    "n_env_access": [r"\bprocess\.env\b", r"\bos\.environ\b", r"\bos\.getenv\s{0,20}\("],
    "n_sensitive_paths": [
        r"\.ssh\b", r"\bid_rsa\b", r"\.npmrc\b", r"\.pypirc\b", r"\.aws/credentials",
        r"/etc/(passwd|shadow)\b", r"\.bash_history\b", r"Login Data", r"Local State",
        r"\.gitconfig\b", r"\bwallet\.dat\b", r"discord(app)?[/\\]",
    ],
    "n_suspicious_hosts": [
        r"pastebin\.com", r"discord(app)?\.com/api/webhooks", r"ngrok(-free)?\.(io|app)",
        r"transfer\.sh", r"\bbit\.ly/", r"oast\.(fun|pro|me|live|site|online)",
        r"interact\.sh", r"burpcollaborator\.net", r"pipedream\.net", r"webhook\.site",
        r"requestbin", r"dropbox\.com/s/",
    ],
    "n_decode_calls": [
        r"\batob\s{0,20}\(", r"Buffer\.from\([^)]{0,200}['\"]base64['\"]", r"\bb64decode\s{0,20}\(",
        r"\bbase64\.(standard_)?b(16|32|64|85)decode\b", r"\bunhexlify\s{0,20}\(",
        r"-(EncodedCommand|enc|e)\s{1,20}[A-Za-z0-9+/=]{20,}", r"\bcodecs\.decode\s{0,20}\(",
        r"\bString\.fromCharCode\s{0,20}\(",
    ],
}
_COMPILED = {k: [re.compile(p) for p in v] for k, v in PATTERNS.items()}
URL_RE = re.compile(r"https?://[^\s'\"<>)]+")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
BASE64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
HEX_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){20,}|\b[0-9a-fA-F]{64,}\b")
# [^\\] thay cho "." de dau gach cheo chi khop 1 cach (tranh backtracking ham mu);
# gioi han 500 ky tu de moi diem bat dau chi quet toi da 500 ky tu (tranh O(n^2)).
STRING_RE = re.compile(r"""(['"])((?:\\.|(?!\1)[^\\]){20,500})\1""")
DECODED_SUSPICIOUS = re.compile(
    r"(Invoke-WebRequest|Invoke-Expression|DownloadString|child_process|subprocess|"
    r"os\.system|https?://|eval\(|exec\(|powershell|/bin/sh|curl |wget )", re.IGNORECASE)
SETUP_DANGEROUS = ("n_process_exec", "n_dynamic_eval", "n_network", "n_decode_calls")
INSTALL_HOOKS = ("preinstall", "install", "postinstall")


@dataclass
class FeatureResult:
    features: dict[str, float]
    schema_version: str = FEATURE_SCHEMA_VERSION
    flags: dict[str, bool] = field(default_factory=dict)
    files_scanned: list[str] = field(default_factory=list)
    files_skipped: list[tuple[str, str]] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _decode_base64(token: str) -> str:
    """Giai ma base64 thanh van ban (thu UTF-8 roi UTF-16LE). Chi doc, khong chay."""
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=False)
    except (binascii.Error, ValueError):
        return ""
    for enc in ("utf-8", "utf-16-le"):
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if text and sum(ch.isprintable() for ch in text) / len(text) > 0.9:
            return text
    return ""


def _load_json(text: str | None) -> dict:
    try:
        doc = json.loads(text or "")
    except (json.JSONDecodeError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _pkg_info(text: str | None) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in (text or "").splitlines():
        if not line.strip():
            break  # het phan header, sau do la mo ta dai
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            out.setdefault(k.strip().lower(), []).append(v.strip())
    return out


def _is_code(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return path.lower().endswith(CODE_EXT) or name in ("package.json", "setup.cfg")


class _Scanner:
    def __init__(self) -> None:
        self.f: dict[str, float] = {k: 0 for k in FEATURE_NAMES}
        self.evidence: list[dict] = []
        self._ev_count: Counter = Counter()

    def hit(self, feature: str, path: str, line: int, snippet: str) -> None:
        self.f[feature] += 1
        if self._ev_count[feature] < MAX_EVIDENCE_PER_FEATURE:
            self._ev_count[feature] += 1
            self.evidence.append({"feature": feature, "path": path, "line": line,
                                  "snippet": snippet.strip()[:160]})

    def note(self, feature: str, path: str, line: int, snippet: str) -> None:
        """Chi ghi bang chung, khong tang gia tri dac trung (dung cho dac trung 0/1)."""
        if self._ev_count[feature] < MAX_EVIDENCE_PER_FEATURE:
            self._ev_count[feature] += 1
            self.evidence.append({"feature": feature, "path": path, "line": line,
                                  "snippet": snippet.strip()[:160]})

    def scan_text(self, path: str, text: str) -> dict[str, int]:
        """Quet mot file; tra ve so lan khop moi dac trung trong file nay."""
        local: Counter = Counter()
        minified = False
        for no, line in enumerate(text.splitlines(), 1):
            self.f["max_line_len"] = max(self.f["max_line_len"], len(line))
            if len(line) > MINIFIED_LINE:
                minified = True
            for feat, regexes in _COMPILED.items():
                for rx in regexes:
                    for m in rx.finditer(line):
                        self.hit(feat, path, no, line[max(0, m.start() - 40):m.end() + 40])
                        local[feat] += 1
            for m in URL_RE.finditer(line):
                self.hit("n_urls", path, no, m.group(0))
            for m in IP_RE.finditer(line):
                if all(int(x) <= 255 for x in m.group(0).split(".")):
                    self.hit("n_ip_literals", path, no, m.group(0))
            for m in BASE64_RE.finditer(line):
                tok = m.group(0)
                self.f["max_base64_len"] = max(self.f["max_base64_len"], len(tok))
                if len(tok) >= 80:
                    self.hit("n_long_base64", path, no, tok[:60] + "...")
                    decoded = _decode_base64(tok)
                    if decoded and DECODED_SUSPICIOUS.search(decoded):
                        self.hit("n_decoded_suspicious", path, no,
                                 "decoded: " + DECODED_SUSPICIOUS.search(decoded).group(0))
            for m in HEX_RE.finditer(line):
                self.hit("n_long_hex", path, no, m.group(0)[:60] + "...")
            for m in STRING_RE.finditer(line):
                e = shannon_entropy(m.group(2))
                if e > self.f["max_string_entropy"]:
                    self.f["max_string_entropy"] = round(e, 4)
        if minified:
            self.f["n_minified_files"] += 1
        return local


def extract_features(content: ArchiveContent, ecosystem: str) -> FeatureResult:
    """Trich dac trung tinh tu noi dung mot goi da doc bang read_archive()."""
    sc = _Scanner()
    res = FeatureResult(features=sc.f, evidence=sc.evidence)
    res.flags = {
        "archive_error": bool(content.error),
        "empty_archive": not content.files,
        "truncated": content.truncated,
        "metadata_missing": False,
    }
    res.files_skipped = list(content.skipped)

    for af in content.files:
        sc.f["n_files"] += 1
        sc.f["total_bytes"] += af.size
        sc.f["max_file_bytes"] = max(sc.f["max_file_bytes"], af.size)
        if not _is_code(af.path):
            continue
        text = af.text()
        if text is None:
            res.files_skipped.append((af.path, "too_large_or_binary"))
            continue
        sc.f["n_code_files"] += 1
        sc.f["code_bytes"] += af.size
        res.files_scanned.append(af.path)
        local = sc.scan_text(af.path, text)
        if af.path.endswith(".py") and af.path != "setup.py":
            sc.f["py_files_outside_setup"] += 1
        if af.path == "setup.py":
            sc.f["has_setup_py"] = 1
            sc.f["setup_py_dangerous_calls"] = sum(local[k] for k in SETUP_DANGEROUS)
            if re.search(r"\bcmdclass\s*=", text):
                sc.f["setup_py_has_cmdclass"] = 1
                sc.note("setup_py_has_cmdclass", af.path, 0, "cmdclass=")

    if ecosystem == "npm":
        _npm_metadata(content, sc, res)
    else:
        _pypi_metadata(content, sc, res)
    return res


def _npm_metadata(content: ArchiveContent, sc: _Scanner, res: FeatureResult) -> None:
    pj = content.get("package.json")
    doc = _load_json(pj.text() if pj else None)
    if not doc:
        res.flags["metadata_missing"] = True
        return
    scripts = doc.get("scripts") if isinstance(doc.get("scripts"), dict) else {}
    for hook in INSTALL_HOOKS:
        cmd = str(scripts.get(hook, ""))
        if not cmd:
            continue
        sc.f["has_install_script"] = 1
        sc.note("has_install_script", "package.json", 0, f"{hook}: {cmd}")
        if re.search(r"\b(node|python3?|sh|bash)\s+\S+", cmd):
            sc.f["install_script_runs_file"] = 1
        if re.search(r"\b(curl|wget)\b|https?://", cmd):
            sc.f["install_script_network"] = 1
    sc.f["has_description"] = int(bool(str(doc.get("description", "")).strip()))
    sc.f["has_license"] = int(bool(doc.get("license")))
    deps = doc.get("dependencies") if isinstance(doc.get("dependencies"), dict) else {}
    sc.f["n_dependencies"] = len(deps)
    sc.f["has_repository"] = int(bool(doc.get("repository")))


def _pypi_metadata(content: ArchiveContent, sc: _Scanner, res: FeatureResult) -> None:
    pkg = content.get("PKG-INFO") or next(
        (f for f in content.files if f.path.endswith(("PKG-INFO", ".dist-info/METADATA"))), None)
    info = _pkg_info(pkg.text() if pkg else None)
    if not info:
        res.flags["metadata_missing"] = True
        return
    summary = (info.get("summary") or [""])[0]
    sc.f["has_description"] = int(bool(summary.strip()) and summary.strip() != "UNKNOWN")
    lic = (info.get("license") or info.get("license-expression") or [""])[0]
    sc.f["has_license"] = int(bool(lic.strip()) and lic.strip() != "UNKNOWN")
    sc.f["n_dependencies"] = len(info.get("requires-dist", []))
    urls = info.get("project-url", []) + info.get("home-page", [])
    sc.f["has_repository"] = int(any(h in u.lower() for u in urls
                                     for h in ("github.com", "gitlab.com", "bitbucket.org")))
