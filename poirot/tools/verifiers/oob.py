#!/usr/bin/env python3
"""Verifier lỗi blind qua callback OOB, dùng cho SSRF/XXE/RCE/Log4Shell theo taxonomy nguồn.

payloads_for(domain, vuln_class) tạo payload chứa marker riêng; verify(finding) ghép dữ liệu interactsh đã ghi với marker, chỉ xác nhận tiêu chí callback khi có tương tác khớp. Không có oob_interactions thì skipped: đã chèn payload nhưng chưa thấy callback không phải xác nhận. Callback DNS/HTTP chứng minh tương tác phù hợp; các hậu quả cao hơn cần bằng chứng riêng theo loại lỗi.
"""
from __future__ import annotations

from tools.verifiers.base import VerifyResult, confirmed, rejected, skipped
from tools.oob_listener import oob_payloads, correlate

# Đổi nhóm finding đầu vào sang taxonomy của oob_listener.
_CLASS_MAP = {
    "ssrf": "ssrf", "server-side request forgery": "ssrf",
    "xxe": "xxe", "xml external entity": "xxe",
    "rce": "rce", "command injection": "rce", "os command injection": "rce",
    "log4shell": "log4shell", "log4j": "log4shell",
}


def payloads_for(domain: str, vuln_class: str) -> dict:
    cls = _CLASS_MAP.get(vuln_class.lower(), vuln_class.lower())
    return oob_payloads(domain, [cls])


def verify(finding: dict, scope_checker=None) -> VerifyResult:
    raw_class = str(finding.get("vuln_class") or finding.get("vuln_type") or "ssrf")
    cls = _CLASS_MAP.get(raw_class.lower(), "ssrf")

    payloads = finding.get("oob_payloads")
    interactions = finding.get("oob_interactions")

    if not payloads:
        return skipped(cls, "no oob_payloads recorded (inject payloads_for() first)")
    if not interactions:
        return skipped(cls, "no oob_interactions recorded — no callback means no confirmation")

    hits = correlate(interactions, payloads)
    relevant = [h for h in hits if h.vuln_class == cls] or hits
    if relevant:
        h = relevant[0]
        return confirmed(
            cls,
            "out-of-band callback correlated to the injected marker",
            [],
            f"blind {h.vuln_class} via {h.protocol} — marker {h.marker}",
        )
    return rejected(cls, "no interaction correlated to the planted marker", [])
