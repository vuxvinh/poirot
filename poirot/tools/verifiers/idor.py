#!/usr/bin/env python3
"""Verifier IDOR/BOLA: đối chiếu hai danh tính và tài nguyên chéo người dùng/tổ chức.

Để tránh chỉ đọc dữ liệu chính mình, yêu cầu hai identity và marker riêng của bên sở hữu đối tượng. Danh tính tấn công gửi request tới đối tượng của bên kia, phản hồi phải chứa marker nạn nhân; request ẩn danh cùng đối tượng phải bị từ chối làm ca đối chứng. Vẫn cần xác nhận hai identity không có quyền chia sẻ hợp lệ theo thiết kế. Thiếu danh tính/marker thì skipped thay vì xác nhận từ status đơn lẻ.
"""
from __future__ import annotations

from tools.verifiers.base import (
    VerifyResult, HttpExchange, confirmed, rejected, skipped, fetch, finding_url,
)

VULN_CLASS = "idor"


def verify(finding: dict, scope_checker=None) -> VerifyResult:
    # URL trỏ đối tượng nạn nhân, nhưng request được gửi BẰNG danh tính tấn công.
    url = str(finding.get("victim_object_url") or finding_url(finding)).strip()
    attacker_headers = finding.get("attacker_headers") or finding.get("identity_a")
    victim_marker = finding.get("victim_marker")

    if not url:
        return skipped(VULN_CLASS, "no victim_object_url in finding")
    if not attacker_headers:
        return skipped(VULN_CLASS, "no attacker identity (attacker_headers) provided")
    if not victim_marker:
        return skipped(VULN_CLASS, "no victim_marker to prove cross-tenant read")

    trace: list[HttpExchange] = []

    # 1. Danh tính A thử lấy đối tượng của bên còn lại.
    ex_a, body_a = fetch(url, headers=attacker_headers, scope_checker=scope_checker,
                         note="attacker reads victim object")
    trace.append(ex_a)
    text_a = body_a.decode("utf-8", "replace")

    if ex_a.status != 200 or str(victim_marker) not in text_a:
        return rejected(
            VULN_CLASS,
            "attacker could not read victim's object",
            trace,
            f"status {ex_a.status}, victim marker present={str(victim_marker) in text_a}",
        )

    # 2. Đối chứng: request ẩn danh tới cùng đối tượng phải bị từ chối.
    ex_anon, body_anon = fetch(url, scope_checker=scope_checker, note="anon control")
    trace.append(ex_anon)
    anon_text = body_anon.decode("utf-8", "replace")
    if ex_anon.status == 200 and str(victim_marker) in anon_text:
        return rejected(
            VULN_CLASS,
            "object is public (anonymous read also succeeds) — not an access-control break",
            trace,
        )

    return confirmed(
        VULN_CLASS,
        "attacker identity read another tenant's object; anonymous access denied",
        trace,
        f"victim marker {victim_marker!r} returned to attacker (anon status {ex_anon.status})",
    )
