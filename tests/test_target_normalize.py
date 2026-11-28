"""Kiểm tra chuẩn hóa target: phân tích URL, host và port.

Bao gồm localhost, URL có/không có protocol, domain thuần, IP public/private; đồng thời đối chiếu normalizer shell của recon_engine.sh với module Python. Hai bên phải trả cùng host/loại, nếu không dữ liệu đầu ra bị tách sang hai thư mục khác nhau.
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


def load_norm():
    path = REPO / "poirot" / "tools" / "target_normalize.py"
    spec = importlib.util.spec_from_file_location("target_normalize", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


# Mỗi bộ gồm đầu vào thô, host mong đợi, port mong đợi và loại mong đợi.
CASES = [
    # localhost có và không có port.
    ("localhost",                 "localhost",  None,  "local"),
    ("localhost:3000",            "localhost",  "3000", "local"),
    ("http://localhost:3000/",    "localhost",  "3000", "local"),
    # URL CÓ protocol.
    ("https://9am.io/",           "9am.io",     None,  "domain"),
    ("https://9am.io/path?q=1#f", "9am.io",     None,  "domain"),
    ("http://user:pass@example.com:8080/x", "example.com", "8080", "domain"),
    # URL KHÔNG có protocol.
    ("9am.io",                    "9am.io",     None,  "domain"),
    ("example.com:443",           "example.com", "443", "domain"),
    ("www.9am.io/",               "www.9am.io", None,  "domain"),
    # Domain: chuẩn hóa chữ hoa/thường và dấu chấm cuối.
    ("HTTPS://Example.COM.",      "example.com", None, "domain"),
    # IP public so với IP private/cục bộ.
    ("192.0.2.10",                "192.0.2.10", None,  "ip"),      # Dải tài liệu RFC-5737 dùng làm ví dụ đại diện IP public trong test.
    ("172.32.0.1",                "172.32.0.1", None,  "ip"),      # Địa chỉ vừa nằm ngoài dải private RFC-1918.
    ("127.0.0.1",                 "127.0.0.1",  None,  "local"),
    ("10.2.77.193",               "10.2.77.193", None, "local"),
    ("192.168.1.10",              "192.168.1.10", None, "local"),
    ("172.16.5.5",                "172.16.5.5", None,  "local"),
    ("http://10.0.0.5:3000/",     "10.0.0.5",   "3000", "local"),
    # CIDR phải giữ prefix và được nhận là dải mạng, không phải một host cục bộ.
    ("10.0.0.0/24",               None,         None,  "cidr"),
    ("192.0.2.0/24",              None,         None,  "cidr"),
]


@pytest.mark.parametrize("raw,host,port,ttype", CASES)
def test_normalize_and_detect(raw, host, port, ttype):
    norm = load_norm()
    if host is not None:  # Host đơn lẻ không có ý nghĩa với CIDR ở ca này; chỉ khẳng định loại.
        h, p = norm.normalize_target(raw)
        assert h == host, f"{raw!r} → host {h!r}, expected {host!r}"
        assert p == port, f"{raw!r} → port {p!r}, expected {port!r}"
    assert norm.detect_target_type(raw) == ttype, f"{raw!r} type"


def test_url_never_leaks_scheme_into_host():
    """Kiểm tra hồi quy lỗi truyền nmap https://9am.io/ và tạo thư mục recon/https:/9am.io sai."""
    norm = load_norm()
    host, _ = norm.normalize_target("https://9am.io/")
    assert "://" not in host and "/" not in host and host == "9am.io"


@pytest.mark.parametrize("raw,ttype", [(c[0], c[3]) for c in CASES])
def test_shell_normalizer_matches_python(raw, ttype):
    """recon_engine.sh --normalize-only phải cho kết quả thống nhất với module Python."""
    out = subprocess.run(
        [BASH, str(RECON_ENGINE), raw, "--normalize-only"],
        capture_output=True, text=True, timeout=30,
    ).stdout
    parsed = dict(
        line.split("=", 1) for line in out.strip().splitlines() if "=" in line
    )
    assert parsed.get("type") == ttype, f"{raw!r}: shell type {parsed!r} != {ttype}"
    norm = load_norm()
    py_host, py_port = norm.normalize_target(raw)
    if ttype != "cidr":  # Ở nhánh shell, CIDR được chuyển tiếp không qua chuẩn hóa host.
        assert parsed.get("host") == py_host, f"{raw!r}: host mismatch"
        assert parsed.get("port", "") == (py_port or ""), f"{raw!r}: port mismatch"
