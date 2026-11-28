"""Lớp phiên xác thực: đọc credential một lần rồi truyền nhất quán qua các bước kiểm thử.

Có thể gộp ba nguồn và loại trùng:
1. Môi trường: POIROT_AUTH_HEADER, nhiều header phân cách bằng newline; POIROT_COOKIE, POIROT_BEARER, POIROT_API_KEY.
2. File JSON: headers là danh sách dạng Cookie: x, X-Foo: y; hoặc các trường cookie, bearer, api_key. Có hỗ trợ file kiểu .env.
3. CLI: --auth-header có thể lặp, cùng --cookie, --bearer, --api-key.

AuthSession tạo dict header cho Python; danh sách đối số -H cho subprocess shell=False; POIROT_AUTH_HEADERS và POIROT_SESSION_ID để tools/_auth_helper.sh dùng từ Bash; session_id ổn định lấy 12 ký tự đầu SHA-256 của header đã chuẩn hóa và sắp xếp.

Không ghi secret vào log/repr/str. Hunt-memory chỉ nhận mã phiên; giá trị header thô được giữ trong bộ nhớ tiến trình để gửi request.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path


_HEADER_RE = re.compile(r"^([A-Za-z0-9!#$%&'*+\-.^_`|~]+)\s*:\s*(.+)$")

ENV_HEADERS = "POIROT_AUTH_HEADERS"  # Python đặt chuỗi header phân cách newline cho Bash đọc.
ENV_SESSION_ID = "POIROT_SESSION_ID"

ENV_HEADER_IN = "POIROT_AUTH_HEADER"  # Đầu vào gồm các mục phân cách bằng newline.
ENV_COOKIE = "POIROT_COOKIE"
ENV_BEARER = "POIROT_BEARER"
ENV_API_KEY = "POIROT_API_KEY"


class AuthSession:
    """Tập header xác thực HTTP kèm session_id ổn định được băm từ nội dung."""

    def __init__(self, headers: list[str] | None = None):
        self._headers: list[str] = []
        for h in headers or []:
            self.add_header(h)

    # ── Thêm và cập nhật dữ liệu ──

    def add_header(self, raw: str) -> None:
        """Thêm header dạng Name: value; từ chối đầu vào sai định dạng."""
        if not raw or not isinstance(raw, str):
            return
        # Chặn CRLF trước: đây chính là kiểu chèn header mà toolkit kiểm tra,
        # nên không gửi request chứa nó và báo đúng lý do
        # thay vì để rơi xuống lỗi regex chung.
        if "\r" in raw or "\n" in raw:
            raise ValueError("header contains CR/LF — refusing (injection risk)")
        raw = raw.strip()
        if not raw:
            return
        m = _HEADER_RE.match(raw)
        if not m:
            raise ValueError(f"invalid header (expected 'Name: value'): {raw[:40]!r}")
        name = m.group(1)
        value = m.group(2)
        canonical = f"{name}: {value}"
        # Loại trùng theo tên không phân biệt hoa/thường và giá trị; khi cùng tên, lần ghi cuối thắng.
        lowered_name = name.lower()
        self._headers = [
            h for h in self._headers
            if not h.lower().startswith(lowered_name + ":")
        ]
        self._headers.append(canonical)

    def add_cookie(self, cookie: str) -> None:
        if cookie:
            self.add_header(f"Cookie: {cookie}")

    def add_bearer(self, token: str) -> None:
        if token:
            self.add_header(f"Authorization: Bearer {token}")

    def add_api_key(self, key: str, header_name: str = "X-API-Key") -> None:
        if key:
            self.add_header(f"{header_name}: {key}")

    # ── Đọc từ các nguồn ──

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "AuthSession":
        env = env if env is not None else os.environ
        s = cls()
        raw = env.get(ENV_HEADER_IN, "")
        if raw:
            for line in raw.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    s.add_header(line)
        if env.get(ENV_COOKIE):
            s.add_cookie(env[ENV_COOKIE])
        if env.get(ENV_BEARER):
            s.add_bearer(env[ENV_BEARER])
        if env.get(ENV_API_KEY):
            s.add_api_key(env[ENV_API_KEY])
        return s

    @classmethod
    def from_file(cls, path: str | Path) -> "AuthSession":
        """Đọc file JSON, ưu tiên cách này, hoặc file key=value kiểu .env."""
        p = Path(path)
        if not p.exists():
            return cls()
        text = p.read_text(encoding="utf-8")
        s = cls()
        stripped = text.lstrip()
        if stripped.startswith("{") or stripped.startswith("["):
            data = json.loads(text)
            if isinstance(data, list):
                for h in data:
                    s.add_header(h)
                return s
            if not isinstance(data, dict):
                raise ValueError(f"auth file {p}: top level must be object or array")
            for h in data.get("headers", []) or []:
                s.add_header(h)
            if data.get("cookie"):
                s.add_cookie(data["cookie"])
            if data.get("bearer"):
                s.add_bearer(data["bearer"])
            if data.get("api_key"):
                s.add_api_key(data["api_key"], data.get("api_key_header", "X-API-Key"))
            return s
        # Nhánh dự phòng đọc kiểu .env.
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k == ENV_COOKIE or k == "COOKIE":
                s.add_cookie(v)
            elif k == ENV_BEARER or k in ("BEARER", "TOKEN"):
                s.add_bearer(v)
            elif k == ENV_API_KEY or k == "API_KEY":
                s.add_api_key(v)
            elif k == ENV_HEADER_IN or k == "AUTH_HEADER":
                # Giá trị có thể chứa newline; tách theo cách không làm hỏng dữ liệu.
                for h in v.splitlines():
                    s.add_header(h)
        return s

    @classmethod
    def from_sources(
        cls,
        env: dict[str, str] | None = None,
        file: str | Path | None = None,
        headers: list[str] | None = None,
        cookie: str | None = None,
        bearer: str | None = None,
        api_key: str | None = None,
    ) -> "AuthSession":
        """Gộp môi trường, file và tham số tường minh; khi trùng tên, tham số tường minh được ưu tiên."""
        s = cls.from_env(env)
        if file:
            for h in cls.from_file(file).headers_list():
                s.add_header(h)
        for h in headers or []:
            s.add_header(h)
        if cookie:
            s.add_cookie(cookie)
        if bearer:
            s.add_bearer(bearer)
        if api_key:
            s.add_api_key(api_key)
        return s

    # ── Tạo đầu ra ──

    def is_empty(self) -> bool:
        return not self._headers

    def headers_list(self) -> list[str]:
        return list(self._headers)

    def headers_dict(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for h in self._headers:
            name, _, value = h.partition(":")
            out[name.strip()] = value.strip()
        return out

    def curl_args(self) -> list[str]:
        """Danh sách đối số cho subprocess: -H, giá trị, -H, giá trị, ..."""
        out: list[str] = []
        for h in self._headers:
            out.extend(["-H", h])
        return out

    def session_id(self) -> str:
        """Hash hex 12 ký tự ổn định từ header chuẩn hóa; phiên rỗng trả chuỗi rỗng.
        
        Phải khớp nhánh Bash trong _auth_helper.sh: cả hai băm các header đã sắp xếp, nối bằng newline và có newline cuối. Vì vậy POIROT_SESSION_ID do Python đặt và mã Bash tự tính có thể dùng thay nhau.
        """
        if not self._headers:
            return ""
        # Newline cuối khớp hành vi printf dữ liệu qua sort: sort thêm
        # newline khi dòng cuối đầu vào chưa có ký tự kết thúc dòng.
        canonical = "\n".join(sorted(self._headers)) + "\n"
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]

    def env_overlay(self) -> dict[str, str]:
        """Các biến môi trường truyền cho tiến trình con để phía Bash đọc được."""
        if self.is_empty():
            return {}
        return {
            ENV_HEADERS: "\n".join(self._headers),
            ENV_SESSION_ID: self.session_id(),
        }

    def export_to_env(self, env: dict[str, str] | None = None) -> None:
        """Cập nhật trực tiếp dict môi trường được truyền vào, hoặc os.environ."""
        target = env if env is not None else os.environ
        overlay = self.env_overlay()
        if overlay:
            target.update(overlay)
        else:
            # Xóa giá trị cũ để công cụ phía sau không vô tình
            # dùng lại phiên xác thực trước đó.
            target.pop(ENV_HEADERS, None)
            target.pop(ENV_SESSION_ID, None)

    def redacted(self) -> dict[str, str]:
        """Dạng hiển thị cho người đọc: tên header đi kèm giá trị đã che."""
        out: dict[str, str] = {}
        for h in self._headers:
            name, _, value = h.partition(":")
            value = value.strip()
            if len(value) <= 6:
                masked = "***"
            else:
                masked = value[:3] + "***" + value[-2:]
            out[name.strip()] = masked
        return out

    def describe(self) -> str:
        """Mô tả một dòng dùng cho log; không chứa giá trị thô."""
        if self.is_empty():
            return "auth: none (anonymous)"
        names = sorted({h.partition(":")[0].strip() for h in self._headers})
        return f"auth: session={self.session_id()} headers=[{', '.join(names)}]"

    # ── Bảo vệ dữ liệu ──

    def __repr__(self) -> str:
        return f"AuthSession(session_id={self.session_id()!r}, n_headers={len(self._headers)})"

    def __str__(self) -> str:
        return self.describe()


def add_cli_args(parser) -> None:
    """Gắn các cờ xác thực vào parser argparse tại một nơi để tái sử dụng."""
    grp = parser.add_argument_group("auth (optional — opts you into auth-aware hunting)")
    grp.add_argument(
        "--auth-header", action="append", default=[], metavar="'Name: value'",
        help="Add an HTTP header to every outbound request (repeatable).",
    )
    grp.add_argument("--cookie", default=None, help="Shorthand for --auth-header 'Cookie: ...'.")
    grp.add_argument("--bearer", default=None, help="Shorthand for --auth-header 'Authorization: Bearer ...'.")
    grp.add_argument("--api-key", dest="api_key", default=None, help="Shorthand for --auth-header 'X-API-Key: ...'.")
    grp.add_argument(
        "--auth-file", default=None, metavar="PATH",
        help="Load headers from a JSON or .env file (gitignored — put in .private/).",
    )
    grp.add_argument(
        "--auth-from-env", action="store_true",
        help=f"Pick up auth from env vars ({ENV_HEADER_IN}, {ENV_COOKIE}, "
             f"{ENV_BEARER}, {ENV_API_KEY}). Implied if any of these are set.",
    )


def session_from_args(args, env: dict[str, str] | None = None) -> AuthSession:
    """Tạo AuthSession từ Namespace do bộ tham số add_cli_args() tạo."""
    e = env if env is not None else os.environ
    # Có biến auth trong môi trường thì xem là đã chủ động cấu hình, dù không truyền --auth-from-env.
    env_arg = e if (
        getattr(args, "auth_from_env", False)
        or any(e.get(k) for k in (ENV_HEADER_IN, ENV_COOKIE, ENV_BEARER, ENV_API_KEY))
    ) else {}
    return AuthSession.from_sources(
        env=env_arg,
        file=getattr(args, "auth_file", None),
        headers=getattr(args, "auth_header", []) or [],
        cookie=getattr(args, "cookie", None),
        bearer=getattr(args, "bearer", None),
        api_key=getattr(args, "api_key", None),
    )
