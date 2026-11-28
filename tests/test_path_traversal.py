"""Kiểm tra chống path traversal khi xử lý target.

Target có thể đến từ CLI hoặc client MCP không đáng tin. pathlib không tự thu gọn mọi .. và thành phần đường dẫn tuyệt đối có thể thay gốc ghép đường dẫn, nên target chưa kiểm tra như ../../etc/x hoặc /etc/x từng dẫn đọc/ghi recon ra ngoài thư mục cho phép. Test giữ bản sửa ở từng lớp: chuẩn hóa Python, adapter MCP và recon_engine.sh.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
RECON_ENGINE = REPO / "poirot" / "tools" / "recon_engine.sh"
BASH = os.environ.get("POIROT_TEST_BASH") or shutil.which("bash") or "bash"

TRAVERSAL = [
    "../../../etc/cron.d/x",
    "/etc/cron.d/x",
    "./../../tmp/pwn",
    "..",
    "$(whoami)",   # Ký tự command substitution không được trở thành tên thư mục.
    "",
]
SAFE = ["9am.io", "localhost", "10.0.0.5", "sub.example.com", "192.0.2.10"]


def load_norm():
    path = REPO / "poirot" / "tools" / "target_normalize.py"
    spec = importlib.util.spec_from_file_location("target_normalize", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_adapters():
    import sys
    sys.path.insert(0, str(REPO / "poirot"))
    path = REPO / "poirot" / "mcp" / "poirot-mcp" / "adapters.py"
    spec = importlib.util.spec_from_file_location("bh_adapters", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("bad", TRAVERSAL)
def test_safe_target_dirname_rejects(bad):
    norm = load_norm()
    assert norm.safe_target_dirname(bad) is None


@pytest.mark.parametrize("good", SAFE)
def test_safe_target_dirname_accepts(good):
    norm = load_norm()
    assert norm.safe_target_dirname(good) == good


def test_safe_dirname_never_contains_separators():
    norm = load_norm()
    for good in SAFE:
        name = norm.safe_target_dirname(good)
        assert name and "/" not in name and ".." not in name


@pytest.mark.parametrize("bad", ["../../../../etc", "..", "/etc"])
def test_mcp_adapters_reject_traversal(bad):
    a = load_adapters()
    assert a.read_recon_file(bad, "subdomains/all.txt").get("error") == "INVALID_TARGET"
    assert a.attack_surface(bad).get("error") == "INVALID_TARGET"
    assert a.list_findings(bad).get("error") == "INVALID_TARGET"


def test_mcp_read_recon_file_rejects_relative_escape():
    a = load_adapters()
    # Ngay cả target hợp lệ cũng không được cho phần đường dẫn tương đối thoát ra ngoài.
    assert a.read_recon_file("example.com", "../../../etc/passwd").get("error") == "INVALID_TARGET"


@pytest.mark.parametrize("bad", ["../../etc", "/etc/passwd/../..", "..%2f..%2fetc"])
def test_recon_engine_refuses_unsafe_target(bad):
    proc = subprocess.run(
        [BASH, str(RECON_ENGINE), bad, "--normalize-only"],
        capture_output=True, text=True, timeout=30,
    )
    # /etc/passwd có thể tồn tại và bị hiểu là file danh sách host; vì vậy các chuỗi
    # chỉ nhằm đi lùi thư mục phải bị từ chối với mã 2, không được trả 0 rồi quét.
    assert proc.returncode == 2, f"{bad!r} not refused: rc={proc.returncode} {proc.stdout}"
