"""Với công cụ scanner còn thiếu trong pipeline recon, phải in lệnh cài cho cả macOS và Linux, thay vì chỉ báo chưa cài rồi bỏ qua."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

HELPER = Path(__file__).resolve().parents[1] / "poirot" / "tools" / "_dep_hint.sh"

# Các công cụ được nêu trong báo cáo lỗi.
TOOLS = ["subfinder", "httpx", "nuclei", "gau", "ffuf", "nmap"]


def _hint(tool: str) -> str:
    return subprocess.run(
        ["bash", "-c", f'. "{HELPER}"; dep_install_hint {tool}'],
        capture_output=True, text=True, timeout=30,
    ).stdout


@pytest.mark.parametrize("tool", TOOLS)
def test_hint_has_both_os(tool):
    out = _hint(tool)
    assert "macOS:" in out, f"{tool}: no macOS hint"
    assert "Linux:" in out, f"{tool}: no Linux hint"
    # Mỗi dòng gợi ý phải có lệnh cài thực tế, không được để trống.
    for line in out.splitlines():
        if line.strip().startswith(("macOS:", "Linux:")):
            assert line.split(":", 1)[1].strip(), f"{tool}: empty command line"


def test_httpx_avoids_brew_trap():
    """brew install httpx trỏ tới công cụ Python khác với httpx cần ở đây. Lệnh được đề xuất phải dùng go install; ghi chú vẫn có thể nhắc brew để cảnh báo nhầm công cụ."""
    out = _hint("httpx")
    cmd_lines = [
        ln for ln in out.splitlines()
        if ln.strip().startswith(("macOS:", "Linux:"))
    ]
    assert cmd_lines and all("go install" in ln for ln in cmd_lines)
    assert not any("brew install httpx" in ln for ln in cmd_lines)


def test_warn_missing_returns_zero():
    """warn_missing không được trả mã lỗi khác 0 làm hỏng pipeline đang bật pipefail."""
    rc = subprocess.run(
        ["bash", "-c", f'log_warn(){{ echo "$1"; }}; . "{HELPER}"; warn_missing nmap x'],
        capture_output=True, text=True, timeout=30,
    ).returncode
    assert rc == 0
