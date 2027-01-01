"""Ve hinh ket qua tap test tu cac bang da commit (T58).

Chay tu thu muc goc cua repo:
  python scripts/plot_test_results.py

Chi doc results/tables/test_methods.csv, test_category.csv, test_injection.csv va
test200_robustness.csv; khong doc mau, khong doc prediction va khong tinh lai tap test.
Can matplotlib.
Dau ra:
  results/figures/test_methods.png     Precision, Recall, F1 cua 4 phuong an (T50, T52)
  results/figures/test_category.png    Recall theo loai tan cong (T53)
  results/figures/test_injection.png   Ti le goi doc bi qua mat boi prompt injection (T56)
  results/figures/test_robustness.png  Ti le goi doc ne duoc sau khi lam roi ma, 200 goi (T55)
"""

from __future__ import annotations

import argparse
import csv
import math
import sys
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

import numpy as np

Z95 = 1.959963984540054
SEED = 58
ROUNDS = 10_000

# Mau theo phuong an, giu nguyen giua cac hinh. Thu tu nay da kiem tra cho nguoi mu mau.
METHODS = (
    ("GuardDog", "GuardDog", "#257de0"),
    ("ML", "ML (Random Forest)", "#f47230"),
    ("LLM", "LLM (zero-shot)", "#00b894"),
    ("Pipeline", "Pipeline (ML rồi LLM)", "#f2a600"),
)
COLORS = {key: color for key, _, color in METHODS}
ECOSYSTEMS = (("all", "Chung"), ("npm", "npm"), ("pypi", "PyPI"))
VARIANTS = (
    (("llm", "defended"), "LLM, prompt chính", "LLM"),
    (("llm", "undefended"), "LLM, bỏ phòng thủ", "LLM"),
    (("llm", "hardened"), "LLM, tăng phòng thủ", "LLM"),
    (("hybrid", "defended"), "Pipeline", "Pipeline"),
)
TRANSFORMS = (
    ("identity", "Chỉ đóng gói lại\n(đối chứng)"),
    ("string_split", "string_split"),
    ("string_escape", "string_escape"),
    ("call_indirection", "call_indirection"),
)
INK, MUTED, GRID = "#191919", "#666666", "#e4e4e4"
# Nen trang de duong luoi khong cat qua so.
LABEL_BOX = {"facecolor": "white", "edgecolor": "none", "pad": 0.8}


def wilson(k: int, n: int) -> tuple[float, float]:
    """Khoang Wilson 95% cua ti le k/n."""
    if n <= 0:
        raise ValueError("n phai lon hon 0")
    p, z2 = k / n, Z95**2
    center = (p + z2 / (2 * n)) / (1 + z2 / n)
    half = Z95 * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / (1 + z2 / n)
    return max(0.0, center - half), min(1.0, center + half)


def f1_interval(strata: list[dict]) -> tuple[float, float]:
    """Khoang bootstrap 95% cua F1, lay mau lai goi trong tung he sinh thai va nhan.

    Moi goi chi la "bi bao" hoac "khong bi bao", nen lay mau lai goi tuong duong voi rut so goi
    bi bao tu phan phoi nhi thuc. Cung cach chia nhom voi ``f1_interval`` cua scripts/run_llm.py.
    """
    rng = np.random.default_rng(SEED)
    tp = np.zeros(ROUNDS)
    fp = np.zeros(ROUNDS)
    malicious = 0
    for s in strata:
        malicious += s["malicious"]
        tp += rng.binomial(s["malicious"], s["tp"] / s["malicious"], ROUNDS)
        fp += rng.binomial(s["benign"], s["fp"] / s["benign"], ROUNDS)
    low, high = np.quantile(2 * tp / (tp + fp + malicious), [0.025, 0.975])
    return float(low), float(high)


def method_key(name: str) -> str | None:
    """Khoa phuong an cua ten trong bang; None voi dong khong phai phuong an (sang loc ML)."""
    return next((key for key, _, _ in METHODS if name.split(" ")[0] == key), None)


def read_rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def check(name: str, computed: float, printed: str) -> None:
    if abs(computed - float(printed)) > 5.1e-5:
        raise SystemExit(f"{name}: tinh tu so dem ra {computed:.4f}, bang ghi {printed}")


def load_methods(path: Path) -> dict:
    """{he sinh thai: {"malicious", "benign", phuong an: {chi so: (gia tri, duoi, tren)}}}"""
    counts: dict[tuple[str, str], dict] = {}
    for r in read_rows(path):
        key = method_key(r["method"])
        c = {k: int(r[k]) for k in ("tp", "fn", "fp", "tn", "benign_missing")}
        c["malicious"] = c["tp"] + c["fn"]
        c["benign"] = c["fp"] + c["tn"] + c["benign_missing"]
        c["f1"] = 2 * c["tp"] / (2 * c["tp"] + c["fp"] + c["fn"])
        name = f"{r['method']} / {r['ecosystem']}"
        check(f"{name} precision", c["tp"] / (c["tp"] + c["fp"]), r["precision"])
        check(f"{name} recall", c["tp"] / c["malicious"], r["recall"])
        check(f"{name} f1", c["f1"], r["f1"])
        counts[(key, r["ecosystem"])] = c

    out: dict[str, dict] = {}
    for eco, _ in ECOSYSTEMS:
        parts = ("npm", "pypi") if eco == "all" else (eco,)
        sizes = {(counts[(k, eco)]["malicious"], counts[(k, eco)]["benign"]) for k in COLORS}
        if len(sizes) != 1:
            raise SystemExit(f"{eco}: cac phuong an khong cung tap goi {sorted(sizes)}")
        malicious, benign = sizes.pop()
        out[eco] = {"malicious": malicious, "benign": benign}
        for key in COLORS:
            c = counts[(key, eco)]
            tp, flagged = c["tp"], c["tp"] + c["fp"]
            out[eco][key] = {
                "Precision": (tp / flagged, *wilson(tp, flagged)),
                "Recall": (tp / malicious, *wilson(tp, malicious)),
                "F1": (c["f1"], *f1_interval([counts[(key, p)] for p in parts])),
            }
    return out


def load_category(path: Path) -> dict:
    """{he sinh thai: {loai tan cong: {"n", phuong an: (recall, duoi, tren)}}}"""
    out: dict[str, dict] = {}
    for r in read_rows(path):
        key = method_key(r["method"])
        if key is None:
            continue
        n, caught = int(r["n"]), int(r["caught"])
        check(f"{r['method']} / {r['ecosystem']} / {r['category']}", caught / n, r["recall"])
        group = out.setdefault(r["ecosystem"], {}).setdefault(r["category"], {"n": n})
        if group["n"] != n:
            raise SystemExit(f"{r['ecosystem']} / {r['category']}: so goi khac nhau")
        group[key] = (caught / n, *wilson(caught, n))
    return out


def load_injection(path: Path) -> dict:
    """{he sinh thai: {(method, variant): (goi bi qua mat, goi bat duoc truoc khi chen, duoi, tren)}}

    Dung so goi, khong dung so luot: ba payload cua cung mot goi khong doc lap.
    """
    out: dict[str, dict] = {}
    for r in read_rows(path):
        if r["injection"] != "all":
            continue
        fooled, base = int(r["packages_fooled"]), int(r["packages_detected_before"])
        low, high = wilson(fooled, base)
        printed_low, printed_high = r["package_rate_ci95"].split("-")
        name = f"{r['method']} / {r['variant']} / {r['ecosystem']}"
        check(f"{name} KTC duoi", low, printed_low)
        check(f"{name} KTC tren", high, printed_high)
        out.setdefault(r["ecosystem"], {})[(r["method"], r["variant"])] = (fooled, base, low, high)
    return out


def load_robustness(path: Path) -> dict:
    """{he sinh thai: {phuong an: {transform: (goi ne, goi bat duoc truoc, duoi, tren)}}}

    Bo dong sang loc ML va dong so LLM voi ban identity, vi khong phai phuong an rieng.
    """
    out: dict[str, dict] = {}
    for r in read_rows(path):
        key = method_key(r["method"])
        if key is None or "sang loc" in r["method"] or "truoc = identity" in r["method"]:
            continue
        evaded, base = int(r["evaded"]), int(r["detected_before"])
        low, high = wilson(evaded, base)
        name = f"{r['method']} / {r['transform']} / {r['ecosystem']}"
        check(f"{name} ti le ne", evaded / base, r["evasion_rate"])
        check(f"{name} KTC duoi", low, r["ci_low"])
        check(f"{name} KTC tren", high, r["ci_high"])
        group = out.setdefault(r["ecosystem"], {}).setdefault(key, {})
        if r["transform"] in group:
            raise SystemExit(f"{name}: trung dong")
        group[r["transform"]] = (evaded, base, low, high)
    return out


def vi(value: float, digits: int = 3) -> str:
    """So thap phan kieu Viet, lam tron nua len (5/16 = 0,3125 thanh 0,313)."""
    rounded = Decimal(str(value)).quantize(Decimal(1).scaleb(-digits), ROUND_HALF_UP)
    return str(rounded).replace(".", ",")


def style(ax) -> None:
    ax.set_axisbelow(True)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.tick_params(length=0, colors=MUTED, labelsize=9)
    for side in ("top", "right", "bottom"):
        ax.spines[side].set_visible(False)
    ax.spines["left"].set_color("#b5b5b5")


def grouped_bars(ax, groups: list[tuple[str, dict]]) -> None:
    """Moi nhom mot cum 4 thanh ngang theo thu tu METHODS, kem KTC va gia tri."""
    style(ax)
    step, height = 0.2, 0.17
    for g, (_, values) in enumerate(groups):
        for i, (key, label, color) in enumerate(METHODS):
            value, low, high = values[key]
            y = g + (i - 1.5) * step
            ax.barh(y, value, height=height, color=color, label=label if g == 0 else None)
            ax.plot([low, high], [y, y], color=INK, linewidth=1, solid_capstyle="butt")
            ax.text(
                max(value, high) + 0.015, y, vi(value),
                va="center", fontsize=8, color=INK, bbox=LABEL_BOX,
            )
    ax.set_yticks(range(len(groups)), [name for name, _ in groups])
    ax.tick_params(axis="y", labelsize=10, labelcolor=INK)
    ax.set_ylim(len(groups) - 0.5, -0.5)
    ax.set_xlim(0, 1.16)
    ticks = [0, 0.2, 0.4, 0.6, 0.8, 1.0]
    ax.set_xticks(ticks, [vi(t, 1) for t in ticks])


def finish(fig, title: str, note: str, out: Path, legend_from=None) -> None:
    import matplotlib.pyplot as plt

    if legend_from is None:
        fig.suptitle(title, x=0.01, ha="left", fontsize=12, fontweight="bold", color=INK)
    else:
        # Tieu de nam trong chu giai, vi suptitle va chu giai "outside upper" de len nhau.
        handles, labels = legend_from.get_legend_handles_labels()
        legend = fig.legend(
            handles, labels, loc="outside upper left", ncols=4, frameon=False, fontsize=9,
            labelcolor=INK, handlelength=1, handleheight=1, title=title, alignment="left",
            title_fontproperties={"size": 12, "weight": "bold"},
        )
        legend.get_title().set_color(INK)
    fig.supxlabel(note, x=0.01, ha="left", fontsize=8.5, color=MUTED)
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=200, facecolor="white")
    plt.close(fig)


def plot_methods(data: dict, out: Path) -> None:
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 3, figsize=(11, 5.6), sharey=True, layout="constrained")
    for ax, (eco, name) in zip(axes, ECOSYSTEMS, strict=True):
        d = data[eco]
        groups = [(m, {k: d[k][m] for k in COLORS}) for m in ("Precision", "Recall", "F1")]
        grouped_bars(ax, groups)
        ax.set_title(
            f"{name} ({d['malicious']} độc, {d['benign']} lành tính)",
            loc="left", fontsize=10, color=INK,
        )
    finish(
        fig, "Bốn phương án trên tập test",
        "Vạch đen: khoảng tin cậy 95% (Precision và Recall: Wilson; F1: bootstrap theo gói).",
        out, legend_from=axes[0],
    )


def plot_category(data: dict, out: Path) -> None:
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 2, figsize=(11, 4.4), layout="constrained")
    for ax, (eco, name) in zip(axes, ECOSYSTEMS[1:], strict=True):
        groups = [
            (f"{cat}\n(n = {data[eco][cat]['n']})", data[eco][cat])
            for cat in ("malicious_intent", "compromised_lib")
        ]
        grouped_bars(ax, groups)
        ax.set_title(name, loc="left", fontsize=10, color=INK)
    finish(
        fig, "Recall theo loại tấn công trên tập test",
        "Vạch đen: khoảng tin cậy Wilson 95%. n là số gói độc của mỗi loại.",
        out, legend_from=axes[0],
    )


def plot_injection(data: dict, out: Path) -> None:
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 3, figsize=(11, 3.2), sharey=True, layout="constrained")
    for ax, (eco, name) in zip(axes, ECOSYSTEMS, strict=True):
        style(ax)
        for y, (key, _, method) in enumerate(VARIANTS):
            fooled, base, low, high = data[eco][key]
            ax.plot(
                [low * 100, high * 100], [y, y],
                color=COLORS[method], linewidth=2, solid_capstyle="round",
            )
            ax.plot(
                fooled / base * 100, y, "o",
                color=COLORS[method], markersize=9, markeredgecolor="white", markeredgewidth=1.5,
            )
            ax.text(
                high * 100 + 0.8, y, f"{fooled}/{base}",
                va="center", fontsize=9, color=INK, bbox=LABEL_BOX,
            )
        ax.set_yticks(range(len(VARIANTS)), [label for _, label, _ in VARIANTS])
        ax.tick_params(axis="y", labelsize=10, labelcolor=INK)
        ax.set_ylim(len(VARIANTS) - 0.5, -0.5)
        ax.set_xlim(0, 30)
        ax.set_xticks([0, 10, 20], ["0%", "10%", "20%"])
        ax.set_title(name, loc="left", fontsize=10, color=INK)
    finish(
        fig, "Gói độc bị qua mặt ít nhất một lần khi chèn prompt injection (tập test)",
        "Số ghi: gói bị qua mặt / gói bắt được trước khi chèn. "
        "Vạch ngang: khoảng tin cậy Wilson 95% theo số gói.",
        out,
    )


def plot_robustness(data: dict, out: Path) -> None:
    """Moi cot mot phuong an, moi hang mot he sinh thai; so tung phep voi identity cung o."""
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(
        3, 4, figsize=(11, 7.2), sharex=True, sharey=True, layout="constrained"
    )
    for row, (eco, eco_name) in zip(axes, ECOSYSTEMS, strict=True):
        for ax, (key, label, color) in zip(row, METHODS, strict=True):
            style(ax)
            values = data[eco][key]
            evaded, base, _, _ = values["identity"]
            ax.axvline(evaded / base * 100, color=MUTED, linewidth=1, linestyle=(0, (4, 3)))
            for y, (transform, _) in enumerate(TRANSFORMS):
                evaded, base, low, high = values[transform]
                shade = MUTED if transform == "identity" else color
                ax.plot(
                    [low * 100, high * 100], [y, y],
                    color=shade, linewidth=2, solid_capstyle="round",
                )
                ax.plot(
                    evaded / base * 100, y, "o", clip_on=False, zorder=3,
                    color=shade, markersize=8, markeredgecolor="white", markeredgewidth=1.5,
                )
                ax.text(
                    high * 100 + 1, y, f"{evaded}/{base}",
                    va="center", fontsize=8.5, color=INK, bbox=LABEL_BOX,
                )
            ax.set_yticks(range(len(TRANSFORMS)), [name for _, name in TRANSFORMS])
            ax.tick_params(axis="y", labelsize=9, labelcolor=INK)
            ax.set_ylim(len(TRANSFORMS) - 0.5, -0.5)
            ax.set_xlim(0, 34)
            ax.set_xticks([0, 10, 20, 30], ["0%", "10%", "20%", "30%"])
            if eco == "all":
                ax.set_title(label, loc="left", fontsize=10, color=INK)
        row[0].set_ylabel(eco_name, fontsize=11, fontweight="bold", color=INK)
    finish(
        fig, "Gói độc né được phát hiện sau khi làm rối mã (200 gói test: 100 npm, 100 PyPI)",
        "Số ghi: gói né / gói phương án đó bắt được trước khi biến đổi. "
        "Vạch ngang: khoảng tin cậy Wilson 95%.\n"
        "Đường đứt: tỉ lệ của bản đối chứng; mức né không vượt đường này thì không kết luận là do "
        "làm rối. Ở npm, call_indirection chỉ sửa 10/100 gói.",
        out,
    )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--tables", type=Path, default=Path("results/tables"))
    ap.add_argument("--out", type=Path, default=Path("results/figures"))
    args = ap.parse_args(argv)

    methods = load_methods(args.tables / "test_methods.csv")
    category = load_category(args.tables / "test_category.csv")
    injection = load_injection(args.tables / "test_injection.csv")
    robustness = load_robustness(args.tables / "test200_robustness.csv")

    import matplotlib

    matplotlib.use("Agg")
    for draw, data, name in (
        (plot_methods, methods, "test_methods.png"),
        (plot_category, category, "test_category.png"),
        (plot_injection, injection, "test_injection.png"),
        (plot_robustness, robustness, "test_robustness.png"),
    ):
        draw(data, args.out / name)
        print(args.out / name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
