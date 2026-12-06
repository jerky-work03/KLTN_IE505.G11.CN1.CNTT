"""Archive hash and near-duplicate grouping.

Hai goi khac ten nhung cung ma nguon (vi du hang nghin goi cua mot chien dich chi khac
dong ``name=...`` trong setup.py) co file archive khac nhau tung byte, nen kiem tra
SHA-256 cua archive khong bat duoc. Module nay so sanh NOI DUNG ma nguon:

1. Chuan hoa: ghep cac file ma (sap theo duong dan), thay ten goi va phien ban bang
   PKGNAME / PKGVER, gop khoang trang. Bo file sinh tu dong chua ten goi (PKG-INFO,
   *.egg-info/, *.dist-info/).
2. Trung tuyet doi: cung ma bam SHA-256 cua noi dung da chuan hoa.
3. Gan trung: Jaccard uoc luong tren tap "shingle" (5 token lien tiep) bang phac thao
   bottom-k, nguong mac dinh 0,8. Chi so tren dai dien cua cac nhom trung tuyet doi.
4. Gom cum bang union-find trong tung he sinh thai. Cum co ca nhan doc hai va lanh
   tinh duoc danh dau ``mixed_label``.

Chi doc noi dung trong bo nho (qua kltn.data.archive), khong chay ma.
"""

from __future__ import annotations

import hashlib
import heapq
import re
from collections import defaultdict
from dataclasses import dataclass

from kltn.data.archive import ArchiveContent

CODE_EXT = (".js", ".mjs", ".cjs", ".ts", ".jsx", ".py", ".pyw", ".sh", ".ps1", ".bat", ".cmd")
CONFIG_NAMES = ("package.json", "setup.cfg", "pyproject.toml")
GENERATED = re.compile(r"(^|/)(PKG-INFO|[^/]+\.egg-info/.*|[^/]+\.dist-info/.*)$")
TOKEN_RE = re.compile(r"\w+|[^\w\s]")
MAX_CODE_CHARS = 2_000_000  # goi rat lon chi lay 2 trieu ky tu dau de so sanh
SHINGLE = 5
SKETCH_K = 128
MIN_SHINGLES = 30  # goi qua it ma: chi xet trung tuyet doi, khong xet gan trung
NEAR_THRESHOLD = 0.8
STAR_LIMIT = 200  # danh sach nguoc dai hon: so voi phan tu dau thay vi so tung cap


@dataclass
class Fingerprint:
    sample_id: str
    ecosystem: str
    exact_hash: str  # "" neu goi khong co ma nguon
    sketch: list[int]  # k gia tri bam nho nhat cua tap shingle
    n_shingles: int
    code_chars: int


def name_variants(package: str) -> list[str]:
    """Cac cach viet ten goi co the xuat hien trong ma (dai truoc ngan sau)."""
    base = package.split("/")[-1]  # @scope/ten -> ten
    out = {package, base, base.replace("-", "_"), base.replace("_", "-"),
           base.replace("-", "").replace("_", "")}
    if package.startswith("@"):
        out.add(package.split("/")[0])
    return sorted((v for v in out if len(v) >= 3), key=len, reverse=True)


def normalize_code(content: ArchiveContent, package: str, version: str) -> str:
    """Ghep va chuan hoa ma nguon cua mot goi de so sanh giua cac goi."""
    parts = []
    for f in sorted(content.files, key=lambda x: x.path):
        name = f.path.rsplit("/", 1)[-1]
        if GENERATED.search(f.path):
            continue
        if not (f.path.lower().endswith(CODE_EXT) or name in CONFIG_NAMES):
            continue
        text = f.text()
        if text is None:
            continue
        parts.append(f"<<{f.path}>>\n{text}")
    code = "\n".join(parts)[:MAX_CODE_CHARS]
    for v in name_variants(package):
        code = re.sub(re.escape(v), "PKGNAME", code, flags=re.IGNORECASE)
    if version and len(version) >= 2:
        code = code.replace(version, "PKGVER")
    return re.sub(r"\s+", " ", code).strip()


def shingle_hashes(code: str) -> set[int]:
    tokens = TOKEN_RE.findall(code)
    out = set()
    for i in range(max(len(tokens) - SHINGLE + 1, 0)):
        h = hashlib.blake2b(" ".join(tokens[i:i + SHINGLE]).encode(), digest_size=8)
        out.add(int.from_bytes(h.digest(), "big"))
    return out


def fingerprint(sample_id: str, ecosystem: str, content: ArchiveContent,
                package: str, version: str) -> Fingerprint:
    code = normalize_code(content, package, version)
    if not code:
        return Fingerprint(sample_id, ecosystem, "", [], 0, 0)
    sh = shingle_hashes(code)
    return Fingerprint(sample_id, ecosystem, hashlib.sha256(code.encode()).hexdigest(),
                       sorted(heapq.nsmallest(SKETCH_K, sh)), len(sh), len(code))


def estimate_jaccard(a: list[int], b: list[int], k: int = SKETCH_K) -> float:
    """Uoc luong Jaccard tu hai phac thao bottom-k."""
    if not a or not b:
        return 0.0
    union_k = heapq.nsmallest(k, set(a) | set(b))
    sa, sb = set(a), set(b)
    return sum(1 for x in union_k if x in sa and x in sb) / len(union_k)


class _UnionFind:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def group(fps: list[Fingerprint], threshold: float = NEAR_THRESHOLD,
          min_shared: int = 8) -> tuple[dict[str, dict], dict[str, int]]:
    """Gom cum trung tuyet doi va gan trung.

    Tra ve ({sample_id: thong tin cum}, thong ke). cluster_id co dang c00001, danh so
    theo thu tu sample_id nho nhat trong cum de ket qua on dinh giua cac lan chay.
    """
    uf = _UnionFind()
    exact_rep: dict[tuple[str, str], str] = {}
    for fp in fps:
        uf.find(fp.sample_id)
        if not fp.exact_hash:
            continue
        key = (fp.ecosystem, fp.exact_hash)
        if key in exact_rep:
            uf.union(fp.sample_id, exact_rep[key])
        else:
            exact_rep[key] = fp.sample_id

    # Gan trung: chi so sanh cac dai dien, tim cap ung vien qua chi muc nguoc
    by_id = {fp.sample_id: fp for fp in fps}
    reps = [by_id[s] for s in exact_rep.values() if by_id[s].n_shingles >= MIN_SHINGLES]
    near_pairs = 0
    for eco in {fp.ecosystem for fp in reps}:
        posting: dict[int, list[str]] = defaultdict(list)
        for fp in reps:
            if fp.ecosystem == eco:
                for h in fp.sketch:
                    posting[h].append(fp.sample_id)
        shared: dict[tuple[str, str], int] = defaultdict(int)
        for ids in posting.values():
            if len(ids) > STAR_LIMIT:
                # Danh sach rat dai (mot chien dich co hang tram bien the): so moi goi voi
                # goi dau danh sach thay vi so tung cap, tranh O(n^2)
                head = by_id[ids[0]]
                for s in ids[1:]:
                    if uf.find(s) != uf.find(head.sample_id) and \
                            estimate_jaccard(head.sketch, by_id[s].sketch) >= threshold:
                        uf.union(s, head.sample_id)
                        near_pairs += 1
                continue
            for i in range(len(ids)):
                for j in range(i + 1, len(ids)):
                    shared[(ids[i], ids[j])] += 1
        for (a, b), n in shared.items():
            if n >= min_shared and uf.find(a) != uf.find(b) and \
                    estimate_jaccard(by_id[a].sketch, by_id[b].sketch) >= threshold:
                uf.union(a, b)
                near_pairs += 1

    members: dict[str, list[str]] = defaultdict(list)
    for fp in fps:
        members[uf.find(fp.sample_id)].append(fp.sample_id)
    out: dict[str, dict] = {}
    for n, ids in enumerate(sorted(members.values(), key=min), 1):
        for s in ids:
            fp = by_id[s]
            out[s] = {"cluster_id": f"c{n:05d}", "cluster_size": len(ids),
                      "exact_group": exact_rep[(fp.ecosystem, fp.exact_hash)]
                      if fp.exact_hash else s,
                      "n_shingles": fp.n_shingles}
    stats = {"samples": len(fps), "exact_groups": len(exact_rep),
             "near_pairs": near_pairs, "clusters": len(members)}
    return out, stats
