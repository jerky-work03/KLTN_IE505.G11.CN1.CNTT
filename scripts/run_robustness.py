"""Tao cap mau goc/obfuscation va tong hop ty le ne phat hien (T55, RQ4).

Khong chay mau: chi doc archive trong bo nho, viet lai ma nguon theo cac phep bien doi da
dang ky truoc trong kltn.robustness.obfuscation, roi ghi lai thanh archive moi.

build: tao cac cap mau va cac dau vao cho tung phuong phap chay lai tren VM.

    PYTHONPATH=src python scripts/run_robustness.py build \
      --jobs ~/kltn-runs/<run>/jobs.json --part val --out-dir ~/kltn-runs/robustness-<ngay>

  Chi lay goi doc thuoc --part cua file split (nhan lay tu split, khong lay tu jobs). Tap train
  khong dung duoc; tap test can them --final.

  Dau ra trong --out-dir (nam ngoai Git):
    archives/<transform>/*.tar.gz   archive da bien doi (de GuardDog/pipeline quet lai)
    jobs_<transform>.json           jobs cho archive da bien doi (dung schema voi guarddog/run_hybrid)
    guarddog/<ten run>-<transform>/ thu muc run GuardDog (jobs, config, bootstrap), chay duoc ngay
    pairs.jsonl                     moi cap: sha256 goc/moi, so cho sua, ket qua kiem tra cu phap
    static_signals.csv              chenh lech tin hieu tinh goc/bien doi (proxy cho ML, khong can model)
    build_config.json               cau hinh va hash dau vao

  Chay lai cac phuong phap tren archive da bien doi (tren VM):
    - GuardDog: KLTN_GD_RUN_DIR=<run> python3 <run>/bootstrap/batch_driver.py run, voi <run> la
      tung thu muc trong guarddog/.
    - ML/Hybrid/LLM: dung run_hybrid voi --jobs jobs_<transform>.json va diem ML tuong ung.
  Nhan va sample_id khong vao prompt; archive bien doi chi dung de do do ben, khong phai du lieu that.

evaluate: ghep du doan goc va du doan sau bien doi thanh bang ty le ne phat hien.

    PYTHONPATH=src python scripts/run_robustness.py evaluate --pairs ~/kltn-runs/robustness-<ngay>/pairs.jsonl \
      --original guarddog=~/r/gd_before.jsonl ml=~/r/ml_before.jsonl \
      --transformed guarddog:string_split=~/r/gd_split.jsonl ml:string_split=~/r/ml_split.jsonl \
      --out-dir ~/kltn-runs/robustness-<ngay>

Quy tac do (Ke_hoach_KLTN.md 3.5): tap chi co mau doc, nen bao recall truoc/sau va ty le ne.
Goc cua moi phuong phap la cac goi chinh phuong phap do bat dung truoc khi bien doi; mau doc
quet loi hay khong co du doan tinh la BO SOT, khong bao gio la lanh tinh.
Mau so luon la cac goi trong pairs.jsonl cua dung phep bien doi do. Phep identity chi dong goi
lai, nen ty le ne cua no la anh huong cua viec dong goi, khong phai cua obfuscation.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from kltn.data.archive import ArchiveContent, read_archive
from kltn.evaluation.compare import load_guarddog, load_truth, match_key
from kltn.features.extractor import extract_features
from kltn.features.schema import FEATURE_GROUPS
from kltn.robustness.obfuscation import (
    OBFUSCATION_VERSION,
    PRE_REGISTERED,
    Pairing,
    evasion_summary,
    transform_archive,
)

# Tin hieu tinh dung lam proxy cho ML: cac nhom dac trung ve hanh vi nguy hiem va lam roi.
GUARDDOG_MIN_RISK = "suspicious"  # rule da chon tren validation (configs/experiments/guarddog.toml)
GUARDDOG_BATCH = 500  # phai bang BATCH_SIZE cua scripts/guarddog/batch_driver.py
SIGNAL_GROUPS = ("install", "behavior", "obfuscation")
SIGNAL_FEATURES = [name for group in SIGNAL_GROUPS for name in FEATURE_GROUPS[group]]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def _commit() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True, cwd=ROOT).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "UNRECORDED"


def _top_prefix(ecosystem: str, package: str, version: str) -> str:
    """Thu muc boc ngoai de GuardDog va trinh doc nhan ra goi (npm: package/, PyPI: ten-ver/)."""
    if ecosystem == "npm":
        return "package"
    safe = package.replace("/", "-").lstrip("@") or "package"
    return f"{safe}-{version}" if version else safe


def _file_name(sample_id: str) -> str:
    return match_key(sample_id).replace("/", "_").replace(":", "_")


def write_targz(files: Iterable, prefix: str, out_path: Path) -> str:
    """Ghi cac file (ArchiveFile co data) thanh .tar.gz co thu muc boc ngoai; tra sha256."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
        for af in files:
            if af.data is None:
                continue
            info = tarfile.TarInfo(name=f"{prefix}/{af.path}")
            info.size = len(af.data)
            info.mtime = 0  # co dinh de archive tai lap duoc
            try:
                info.tobuf(tarfile.USTAR_FORMAT, tar.encoding, tar.errors)
                tar.format = tarfile.USTAR_FORMAT
            except ValueError:  # ten qua dai cho USTAR: chi file nay dung PAX
                tar.format = tarfile.PAX_FORMAT
            tar.addfile(info, io.BytesIO(af.data))
    data = buffer.getvalue()
    out_path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def write_guarddog_run(out: Path, transform: str, jobs: list[dict], commit: str) -> None:
    """Tao thu muc run ma batch_driver.py chay duoc ngay (driver chi tu tao cho run thu thap)."""
    run = out / "guarddog" / f"{out.name}-{transform}"
    (run / "bootstrap").mkdir(parents=True, exist_ok=True)
    for name in ("batch_driver.py", "scan_worker.py"):
        shutil.copyfile(ROOT / "scripts/guarddog" / name, run / "bootstrap" / name)
    _write_json(run / "jobs.json", jobs)
    _write_json(run / "config.json", {
        "run_id": run.name, "mode": f"T55 {transform}", "project_commit": commit,
        "batch_size": GUARDDOG_BATCH, "total_samples": len(jobs),
        "jobs_sha256": sha256_file(run / "jobs.json"),
        "worker_sha256": sha256_file(run / "bootstrap/scan_worker.py"),
        "driver_sha256": sha256_file(run / "bootstrap/batch_driver.py"),
    })


def _content_of(obf, source: str, formats: list[str]) -> ArchiveContent:
    return ArchiveContent(source=source, files=obf.files, formats=list(formats))


def _signal_counts(content: ArchiveContent, ecosystem: str) -> dict[str, float]:
    features = extract_features(content, ecosystem).features
    return {name: features[name] for name in SIGNAL_FEATURES}


def build_command(args: argparse.Namespace) -> int:
    transforms = args.transforms or list(PRE_REGISTERED)
    unknown = [t for t in transforms if t not in PRE_REGISTERED]
    if unknown:
        print(f"Phep bien doi khong co trong danh sach da dang ky: {unknown}", file=sys.stderr)
        return 2
    if args.part == "test" and not args.final:
        print("Tap test bi khoa: them --final khi moi lua chon da chot.", file=sys.stderr)
        return 2
    split_path = args.split.expanduser()
    malicious = {key for key, row in load_truth(split_path, args.part).items()
                 if row["label"] == "malicious"}
    jobs_path = args.jobs.expanduser()
    jobs = json.loads(jobs_path.read_text(encoding="utf-8"))
    jobs = [j for j in jobs if match_key(j["sample_id"]) in malicious]
    if not jobs:
        print(f"Khong co goi doc nao cua tap {args.part} trong {jobs_path.name}.", file=sys.stderr)
        return 2
    jobs.sort(key=lambda j: hashlib.sha256(match_key(j["sample_id"]).encode()).hexdigest())
    if args.limit is not None:
        jobs = jobs[: args.limit]

    out = args.out_dir.expanduser().resolve()
    if any(out.glob("guarddog/*/batches")):
        print(f"{out} da co ket qua quet GuardDog; dung --out-dir moi.", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)
    transformed_jobs: dict[str, list[dict]] = {t: [] for t in transforms}
    pairs: list[dict] = []
    signal_rows: list[dict] = []
    skipped: list[dict] = []

    for job in jobs:
        sample_id, ecosystem = job["sample_id"], job["ecosystem"]
        archive = Path(job["archive_path"])
        try:
            digest = sha256_file(archive)
        except OSError:
            skipped.append({"sample_id": sample_id, "reason": "archive_unreadable"})
            continue
        if digest != job["sha256"].lower():
            skipped.append({"sample_id": sample_id, "reason": "archive_hash_mismatch"})
            continue
        content = read_archive(archive)
        if content.error or not content.files:
            skipped.append({"sample_id": sample_id, "reason": content.error or "empty_archive"})
            continue
        base_signals = _signal_counts(content, ecosystem)
        prefix = _top_prefix(ecosystem, job.get("package", ""), job.get("version", ""))

        for transform in transforms:
            obf = transform_archive(content, ecosystem, transform)
            new_content = _content_of(obf, content.source, content.formats)
            arc_path = out / "archives" / transform / f"{_file_name(sample_id)}.tar.gz"
            new_sha = write_targz(obf.files, prefix, arc_path)
            index = len(transformed_jobs[transform]) + 1
            transformed_jobs[transform].append({
                "index": index, "batch": (index - 1) // GUARDDOG_BATCH + 1,
                "sample_id": sample_id, "ecosystem": ecosystem,
                "package": job.get("package", ""), "version": job.get("version", ""),
                "archive_path": str(arc_path), "sha256": new_sha,
                "group": f"obf_{transform}", "source_label": "malicious",
            })
            new_signals = _signal_counts(new_content, ecosystem)
            pairs.append({
                "sample_id": sample_id, "ecosystem": ecosystem, "split": args.part,
                "transform": transform, "sha256_before": digest,
                "sha256_after": new_sha,
                "changes": obf.change_count, "changed_files": obf.changed_files,
                "files": [{"path": r.path, "changes": len(r.changes),
                           "syntax_checked": r.syntax_checked, "syntax_ok": r.syntax_ok,
                           "reverted": r.reverted} for r in obf.results if r.changes or r.reverted],
            })
            row = {"sample_id": sample_id, "ecosystem": ecosystem, "transform": transform}
            for name in SIGNAL_FEATURES:
                row[f"{name}_before"] = base_signals[name]
                row[f"{name}_after"] = new_signals[name]
            signal_rows.append(row)

    commit = args.commit or _commit()
    for transform, rows in transformed_jobs.items():
        _write_json(out / f"jobs_{transform}.json", rows)
        write_guarddog_run(out, transform, rows, commit)
    _write_jsonl(out / "pairs.jsonl", pairs)
    _write_signals_csv(out / "static_signals.csv", signal_rows)
    config = {
        "run_id": out.name, "project_commit": commit,
        "obfuscation_version": OBFUSCATION_VERSION, "transforms": transforms,
        "part": args.part, "final": args.final, "split_file": split_path.name,
        "split_sha256": sha256_file(split_path), "limit": args.limit,
        "operator": args.operator, "base_samples": len(jobs) - len(skipped),
        "skipped": skipped, "jobs_sha256": sha256_file(jobs_path),
        "created": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    _write_json(out / "build_config.json", config)
    print(f"Da tao {len(pairs)} cap tu {config['base_samples']} mau, bo qua {len(skipped)}.")
    print(_signal_evasion_table(signal_rows))
    return 0


def _write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def _write_jsonl(path: Path, rows: Iterable[Mapping]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")


def _write_signals_csv(path: Path, rows: list[dict]) -> None:
    fields = ["sample_id", "ecosystem", "transform"]
    for name in SIGNAL_FEATURES:
        fields += [f"{name}_before", f"{name}_after"]
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def _signal_evasion_table(rows: list[dict]) -> str:
    """Proxy cho ML: ty le mau co it nhat mot tin hieu bi mat sau bien doi, theo transform."""
    by_transform: dict[str, list[dict]] = {}
    for row in rows:
        by_transform.setdefault(row["transform"], []).append(row)
    out = ["", "Tin hieu tinh (proxy ML): mau mat it nhat mot tin hieu / tong mau co tin hieu",
           "| Transform | Mau co tin hieu | Mat >=1 tin hieu | Ty le |", "|---|---|---|---|"]
    for transform, items in sorted(by_transform.items()):
        had = [r for r in items if any(r[f"{n}_before"] for n in SIGNAL_FEATURES)]
        lost = [r for r in had if any(r[f"{n}_after"] < r[f"{n}_before"] for n in SIGNAL_FEATURES)]
        rate = f"{len(lost) / len(had):.4f}" if had else "-"
        out.append(f"| {transform} | {len(had)} | {len(lost)} | {rate} |")
    return "\n".join(out)


def _load_predictions(path: Path, truth: Mapping[str, dict]) -> dict[str, bool | None]:
    """match_key -> True/False; None khi phuong phap khong ket luan (tinh la bo sot).

    Ket qua GuardDog (thu muc run, hoac dong co ``risk_label``) dung rule da chon, vi ``status``
    cua no khong phai la ket luan. File thieu hoac khong co ket luan nao la loi, khong phai ne.
    """
    path = path.expanduser()
    if not path.exists():
        raise ValueError(f"khong thay file du doan {path}")
    if path.is_dir() or any("risk_label" in r for r in read_jsonl(path)):
        return load_guarddog(path, dict(truth), GUARDDOG_MIN_RISK)
    flags = {match_key(r["sample_id"]): {"malicious": True, "benign": False}.get(r.get("status"))
             for r in read_jsonl(path)}
    if all(flag is None for flag in flags.values()):
        raise ValueError(f"{path.name} khong co ket luan malicious/benign nao "
                         "(file diem ML can ap nguong truoc)")
    return flags


def _load_pairs(path: Path, truth: Mapping[str, dict]) -> dict[str, dict[str, bool]]:
    """transform -> match_key -> phep bien doi co sua goi nay khong."""
    out: dict[str, dict[str, bool]] = {}
    for row in read_jsonl(path.expanduser()):
        key = match_key(row["sample_id"])
        info = truth.get(key)
        if info is None or info["label"] != "malicious" or info["split"] == "train":
            raise ValueError(f"{row['sample_id']} khong phai goi doc cua val/test trong split")
        out.setdefault(row["transform"], {})[key] = row["changes"] > 0
    if not out:
        raise ValueError(f"{path} khong co cap nao")
    return out


def _parse_assignments(items: Sequence[str], two_level: bool) -> dict:
    out: dict = {}
    for item in items:
        name, sep, value = item.partition("=")
        if not sep:
            raise ValueError(f"can dang key=path, nhan duoc {item!r}")
        if two_level:
            method, _, transform = name.partition(":")
            if not transform:
                raise ValueError(f"can method:transform=path, nhan duoc {item!r}")
            out[(method, transform)] = Path(value)
        else:
            out[name] = Path(value)
    return out


def evaluate_command(args: argparse.Namespace) -> int:
    try:
        truth = load_truth(args.split.expanduser(), "all")
        pairs = _load_pairs(args.pairs, truth)
        before = _parse_assignments(args.original, two_level=False)
        after = _parse_assignments(args.transformed, two_level=True)
        for method, transform in after:
            if method not in before:
                raise ValueError(f"thieu du doan goc cho phuong phap {method!r}")
            if transform not in pairs:
                raise ValueError(f"pairs.jsonl khong co phep bien doi {transform!r}")
        before_flags = {method: _load_predictions(path, truth) for method, path in before.items()}
        after_flags = {name: _load_predictions(path, truth) for name, path in after.items()}
    except (ValueError, FileNotFoundError) as exc:
        print(f"Dau vao sai: {exc}", file=sys.stderr)
        return 2

    pairings: list[Pairing] = []
    for (method, transform), flags in sorted(after_flags.items()):
        base, packages = before_flags[method], pairs[transform]
        missing = [sum(f.get(key) is None for key in packages) for f in (base, flags)]
        if any(missing):
            print(f"{method}/{transform}: {missing[0]} goi khong co ket luan truoc, {missing[1]} "
                  f"sau (tren {len(packages)}); tinh la bo sot.", file=sys.stderr)
        pairings += [Pairing(
            sample_id=truth[key]["sample_id"], method=method, transform=transform,
            detected_before=base.get(key) is True, detected_after=flags.get(key) is True,
            changed=changed) for key, changed in sorted(packages.items())]

    summary = evasion_summary(pairings)
    out = args.out_dir.expanduser()
    out.mkdir(parents=True, exist_ok=True)
    (out / "evasion_summary.json").write_text(
        json.dumps({"rows": summary}, indent=2) + "\n", encoding="utf-8")
    print(format_evasion_table(summary))
    return 0


def format_evasion_table(rows: Sequence[Mapping]) -> str:
    def show(value) -> str:
        return "-" if value is None else f"{value:.4f}"

    header = ("| Phuong phap | Transform | Mau | Bat truoc | Bat sau | Ne | Ty le ne "
              "| Recall truoc | Recall sau | Goi co sua | Ne tren goi co sua |")
    out = [header, "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append(
            f"| {r['method']} | {r['transform']} | {r['samples']} | {r['detected_before']} | "
            f"{r['detected_after']} | {r['evaded']} | {show(r['evasion_rate'])} | "
            f"{show(r['recall_before'])} | {show(r['recall_after'])} | {r['changed_samples']} | "
            f"{r['changed_evaded']}/{r['changed_detected_before']} "
            f"({show(r['changed_evasion_rate'])}) |")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    build = commands.add_parser("build", help="tao cap mau goc/obfuscation")
    build.add_argument("--jobs", type=Path, required=True)
    build.add_argument("--split", type=Path, default=ROOT / "data/manifests/split_v1.csv")
    build.add_argument("--part", choices=("val", "test"), required=True, help="khong dung train")
    build.add_argument("--final", action="store_true", help="mo khoa tap test")
    build.add_argument("--transforms", nargs="*", help="mac dinh: tat ca phep da dang ky")
    build.add_argument("--out-dir", type=Path, required=True)
    build.add_argument("--limit", type=int, help="chi lay N mau, chon theo hash cua sample_id")
    build.add_argument("--operator", default="UNRECORDED")
    build.add_argument("--commit", help="commit cua code khi chay ngoai Git")
    build.set_defaults(handler=build_command)

    ev = commands.add_parser("evaluate", help="ghep du doan truoc/sau thanh bang ty le ne")
    ev.add_argument("--split", type=Path, default=ROOT / "data/manifests/split_v1.csv")
    ev.add_argument("--pairs", type=Path, required=True, help="pairs.jsonl cua lenh build")
    ev.add_argument("--original", nargs="+", required=True, metavar="method=path")
    ev.add_argument("--transformed", nargs="+", required=True, metavar="method:transform=path")
    ev.add_argument("--out-dir", type=Path, required=True)
    ev.set_defaults(handler=evaluate_command)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
