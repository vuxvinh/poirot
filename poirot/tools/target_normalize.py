#!/usr/bin/env python3
"""target_normalize.py: parser target thống nhất cho pipeline recon.

Đầu vào như https://9am.io/, 9am.io, localhost:3000 hoặc http://10.0.0.5:8080/path phải thành hostname/IP thuần cho nmap/subfinder và port tùy chọn cho probe. Trước đây recon_engine.sh chuyển nguyên URL vào nmap rồi ghi sai sang recon/https:/9am.io.

Module này làm chuẩn cho tên thư mục và loại target phía Python; normalizer shell được đối chiếu bằng test. Ví dụ normalize_target('https://9am.io/') trả ('9am.io', None), localhost:3000 trả ('localhost', '3000'); 127.0.0.1 được nhận là local, 10.2.3.4 được is_local_target nhận là True.
"""

from __future__ import annotations

import ipaddress
import os
import re

__all__ = [
    "normalize_target",
    "detect_target_type",
    "is_local_target",
    "is_safe_host",
    "safe_target_dirname",
]

_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)


def normalize_target(raw: str) -> tuple[str, str | None]:
    """Đổi URL/host/host:port thành (host, port hoặc None). Bỏ scheme, userinfo, path/query/fragment và dấu chấm cuối; chuyển host về chữ thường; tách port tường minh, hỗ trợ IPv6 có ngoặc. Nếu đối số là file tồn tại thì giữ đường dẫn và không có port để chế độ danh sách host hoạt động."""
    if raw is None:
        return "", None
    s = raw.strip()
    if not s:
        return "", None

    # File đọc được là danh sách host, không phải URL; giữ nguyên đường dẫn.
    if os.path.isfile(s):
        return s, None

    # Bỏ tiền tố scheme://.
    s = _SCHEME_RE.sub("", s)
    # Bỏ path/query/fragment từ dấu /, ? hoặc # đầu tiên.
    s = re.split(r"[/?#]", s, maxsplit=1)[0]
    # Với userinfo user:pass@host, chỉ giữ phần sau @ cuối.
    if "@" in s:
        s = s.rsplit("@", 1)[1]

    port: str | None = None
    host = s

    if s.startswith("["):
        # IPv6 có ngoặc, có thể kèm port như [::1]:3000.
        end = s.find("]")
        if end != -1:
            host = s[1:end]
            rest = s[end + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                port = rest[1:]
    else:
        # Chỉ tách :port khi rõ ràng: có đúng một dấu hai chấm
        # và phía sau là số. Nhiều dấu hai chấm thì giữ như IPv6 thuần.
        if s.count(":") == 1:
            head, _, tail = s.partition(":")
            if tail.isdigit():
                host, port = head, tail

    host = host.rstrip(".").lower()
    return host, port


_CIDR_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$")
_172_PRIVATE_RE = re.compile(r"^172\.(\d{1,3})\.")


def is_local_target(host: str) -> bool:
    """Nhận loopback, private RFC-1918, link-local và host .local. Dùng prefix tường minh thay ipaddress.is_private để khớp normalizer shell; dải tài liệu RFC-5737 192.0.2.0/24 được test dùng làm đại diện IP public, không xếp local ở quy ước này."""
    h = (host or "").lower()
    if h in ("localhost", "ip6-localhost", "::1"):
        return True
    if h.endswith(".localhost") or h.endswith(".local"):
        return True
    if h.startswith(("127.", "10.", "192.168.", "169.254.")):
        return True
    m = _172_PRIVATE_RE.match(h)
    if m and 16 <= int(m.group(1)) <= 31:  # 172.16.0.0 – 172.31.255.255
        return True
    return False


def detect_target_type(target: str) -> str:
    """Trả list/local/cidr/ip/domain. Phải nhận CIDR trước chuẩn hóa để không bỏ /NN như path; cidr ưu tiên hơn local để 10.0.0.0/24 là dải mạng. URL có scheme/port được chuẩn hóa trước khi phân loại host, nên http://10.0.0.5:3000/ là local."""
    if os.path.isfile(target):
        return "list"

    # Nhận CIDR trước từ đầu vào đã bỏ scheme; prefix mạng không có port.
    stripped = _SCHEME_RE.sub("", target.strip()).rstrip("/")
    if _CIDR_RE.match(stripped):
        try:
            net = ipaddress.ip_network(stripped, strict=False)
            return "cidr" if net.num_addresses > 1 else "ip"
        except ValueError:
            pass

    host, _ = normalize_target(target)
    if not host:
        return "domain"
    if is_local_target(host):
        return "local"
    try:
        ipaddress.ip_address(host)
        return "ip"
    except ValueError:
        return "domain"


# Host dùng làm đúng một thành phần tên thư mục: hostname, IPv4 hoặc IPv6.
# Cố ý loại /, backslash, NUL và mọi chuỗi ..
# để target không biến thành đường dẫn thoát thư mục recon.
_SAFE_HOST_RE = re.compile(r"^[a-z0-9._:\[\]-]+$")


def is_safe_host(host: str) -> bool:
    """Trả True nếu host là một thành phần path an toàn, không đi lùi thư mục."""
    if not host or host in (".", ".."):
        return False
    if any(c in host for c in ("/", "\\", "\x00")):
        return False
    if ".." in host:
        return False
    return _SAFE_HOST_RE.fullmatch(host) is not None


def safe_target_dirname(raw: str) -> str | None:
    """Trả host chuẩn hóa dùng được làm tên thư mục đầu ra, hoặc None. Bên gọi phải từ chối khi nhận None, không dùng lại đầu vào thô; fallback như vậy từng cho recon ../../etc/x hoặc /etc/x ghi ngoài vùng recon."""
    host, _ = normalize_target(raw)
    return host if is_safe_host(host) else None


if __name__ == "__main__":  # CLI nhỏ để debug và đối chiếu kết quả shell/Python.
    import sys

    for arg in sys.argv[1:]:
        h, p = normalize_target(arg)
        print(f"{arg}\thost={h}\tport={p or ''}\ttype={detect_target_type(arg)}")
