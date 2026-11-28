"""Ngăn hồi quy khả năng chạy shell giữa macOS/BSD và Linux/GNU.

Trong môi trường macOS/BSD, Bash 3.2 mà nguồn kiểm tra, grep -P, date +%s%N, mktemp không mẫu và phép đổi chữ hoa kiểu Bash 4 có thể hoạt động khác hoặc không hỗ trợ. Những cấu trúc này từng lọt vào script recon/scanner. Test ngăn đưa chúng trở lại và kiểm tra cách thay thế tương thích hoạt động thật.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = [
    REPO / "poirot" / "tools" / "recon_engine.sh",
    REPO / "poirot" / "tools" / "cicd_scanner.sh",
    REPO / "poirot" / "tools" / "vuln_scanner.sh",
    REPO / "poirot" / "tools" / "bypass_403.sh",
    REPO / "scripts" / "full_hunt.sh",
]


def code_lines(path: Path) -> list[str]:
    """Bỏ dòng trống/comment để phần khớp là lệnh thực tế."""
    out = []
    for ln in path.read_text().splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        out.append(ln.split(" #", 1)[0])
    return out


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: p.name)
def test_no_grep_perl_flag(path):
    for ln in code_lines(path):
        assert not re.search(r"grep\s+-\S*P", ln), f"grep -P in {path.name}: {ln.strip()}"


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: p.name)
def test_no_bare_mktemp(path):
    for ln in code_lines(path):
        assert "$(mktemp)" not in ln, f"bare mktemp in {path.name}: {ln.strip()}"


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: p.name)
def test_no_bash4_upper_expansion(path):
    for ln in code_lines(path):
        assert not re.search(r"\$\{[A-Za-z_][A-Za-z0-9_]*\^\^", ln), f"${{x^^}} in {path.name}: {ln.strip()}"


def test_no_date_nanoseconds_usage_form():
    """Không còn dùng trực tiếp command substitution với date +%s%N, vì BSD date không hỗ trợ %N. Lần xuất hiện còn lại nằm trong nhánh dự phòng có kiểm tra của _now_ns."""
    txt = (REPO / "poirot" / "tools" / "vuln_scanner.sh").read_text()
    assert "$(date +%s%N)" not in txt
    assert "_now_ns()" in txt  # Helper tương thích phải tồn tại.


def test_now_ns_helper_returns_positive_integer():
    script = REPO / "poirot" / "tools" / "vuln_scanner.sh"
    # Nạp riêng helper rồi gọi.
    out = subprocess.run(
        ["bash", "-c", f'. "{script}" 2>/dev/null || true; _now_ns'],
        capture_output=True, text=True, timeout=30,
    )
    # _now_ns có thể nằm sau phần parse đối số gây lỗi khi source cả script;
    # nếu cần thì chỉ trích phần hàm tối thiểu để gọi trực tiếp.
    val = out.stdout.strip().splitlines()[-1] if out.stdout.strip() else ""
    if not val.isdigit():
        # Dự phòng: trích và đánh giá đúng phần định nghĩa hàm.
        text = script.read_text()
        start = text.index("_now_ns()")
        end = text.index("\n}\n", start) + 3
        func = text[start:end]
        out = subprocess.run(["bash", "-c", func + "\n_now_ns"],
                             capture_output=True, text=True, timeout=30)
        val = out.stdout.strip()
    assert val.isdigit() and int(val) > 0, f"_now_ns returned {val!r}"
