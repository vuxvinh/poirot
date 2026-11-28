#!/usr/bin/env python3
"""Verifier vượt xác thực/forced browsing: đối chiếu dữ liệu không đăng nhập với nội dung lẽ ra cần quyền.

Chỉ xác nhận khi request không auth tới path đặc quyền nhận 200 và body có success_marker do bên gọi cung cấp. Marker phải là dữ liệu chỉ người được phép mới nhận. Thiếu marker thì không phân biệt chắc được trang public với bypass nên skipped; riêng mã 200 không đủ.
"""
from __future__ import annotations

from tools.verifiers.base import (
    VerifyResult, confirmed, rejected, skipped, fetch, finding_url,
)

VULN_CLASS = "auth-bypass"
_LOGIN_SIGNALS = ("login", "sign in", "sign-in", "password", "unauthorized",
                  "forbidden", "please log in")


def verify(finding: dict, scope_checker=None) -> VerifyResult:
    url = finding_url(finding)
    if not url:
        return skipped(VULN_CLASS, "no url in finding")

    marker = finding.get("success_marker")
    if not marker:
        return skipped(
            VULN_CLASS,
            "no success_marker provided — cannot deterministically confirm a bypass",
        )

    # Cố ý không gửi credential: mô phỏng người truy cập chưa xác thực.
    ex, body = fetch(url, scope_checker=scope_checker, note="anon forced-browse")
    trace = [ex]

    if ex.status != 200:
        return rejected(VULN_CLASS, "privileged path not reachable anonymously",
                        trace, f"status {ex.status}")

    text = body.decode("utf-8", "replace")
    low = text.lower()
    if str(marker) not in text:
        return rejected(VULN_CLASS, "200 but privileged marker absent", trace,
                        f"marker {marker!r} not in anonymous response")
    if any(sig in low for sig in _LOGIN_SIGNALS):
        return rejected(VULN_CLASS, "response looks like a login/denied page", trace)

    return confirmed(
        VULN_CLASS,
        "anonymous request returned 200 containing an authorized-only marker",
        trace,
        f"privileged marker {marker!r} served without authentication",
    )
