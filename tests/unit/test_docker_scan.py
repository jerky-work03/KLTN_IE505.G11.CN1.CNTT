"""Kiem tra tinh chat an toan cua image kltn-scan (T64) ma khong can Docker."""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = (ROOT / "docker/scan/Dockerfile").read_text(encoding="utf-8")
IGNORE = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
SCRIPT = (ROOT / "scripts/scan_docker.sh").read_text(encoding="utf-8")


def instructions(keyword: str) -> list[str]:
    return [line.strip() for line in DOCKERFILE.splitlines()
            if line.strip().upper().startswith(keyword + " ")]


def test_image_copies_only_source_and_configs():
    assert instructions("ADD") == []
    assert instructions("COPY") == ["COPY src/ /app/src/",
                                    "COPY configs/experiments/ /app/configs/experiments/"]


def test_dockerignore_allows_only_source_and_configs():
    rules = [line.strip() for line in IGNORE if line.strip() and not line.startswith("#")]
    assert rules[0] == "**"  # bo het, chi mo lai src/ va configs/experiments/
    assert {r for r in rules if r.startswith("!")} == {"!src/", "!configs/experiments/"}


def test_image_runs_without_root_and_only_numpy():
    users = instructions("USER")
    assert users and users[-1] != "USER root" and users[-1].split()[1].split(":")[0] != "0"
    installs = [line for line in DOCKERFILE.splitlines() if "pip install" in line]
    assert len(installs) == 1 and "numpy" in installs[0] and "scikit" not in installs[0]
    assert "GEMINI_API_KEY" not in DOCKERFILE


def test_run_script_is_hardened():
    for flag in ("--read-only", "--cap-drop ALL", "no-new-privileges", "--pids-limit",
                 "--memory", ":/app/artifacts/models:ro", ":/work:ro", "--network none"):
        assert flag in SCRIPT, flag
    assert "GEMINI_API_KEY=" not in SCRIPT.replace("${GEMINI_API_KEY:-}", "")
    subprocess.run(["bash", "-n", str(ROOT / "scripts/scan_docker.sh")], check=True)
