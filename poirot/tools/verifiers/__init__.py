#!/usr/bin/env python3
"""Thư viện xác minh theo quy tắc để giảm báo nhầm.

Tách discovery khỏi verification: finding do agent/scanner đưa ra vẫn là lead cho đến khi verifier phù hợp tái hiện và có bằng chứng ngoài kết luận AI. Trả boolean cùng trace request/response, không chỉ điểm tin cậy.

API:
  verify_finding(finding, scope_checker=None) -> VerifyResult
  REGISTRY: ánh xạ vuln_class chuẩn tới hàm verify.
  normalize_class(name): đổi alias sang tên nhóm chuẩn.
"""
from __future__ import annotations

from tools.verifiers.base import VerifyResult, skipped
from tools.verifiers import (
    redirect, sensitive_file, auth_bypass, sqli, idor, oob, xss,
)

# Ánh xạ nhóm chuẩn tới hàm verify.
REGISTRY = {
    "open-redirect": redirect.verify,
    "sensitive-file": sensitive_file.verify,
    "auth-bypass": auth_bypass.verify,
    "sqli": sqli.verify,
    "idor": idor.verify,
    "xss": xss.verify,
    "ssrf": oob.verify,
    "xxe": oob.verify,
    "rce": oob.verify,
    "log4shell": oob.verify,
}

# Ánh xạ alias sang nhóm chuẩn; so sau khi chuẩn hóa chữ thường/dấu câu.
_ALIASES = {
    "open redirect": "open-redirect",
    "openredirect": "open-redirect",
    "redirect": "open-redirect",
    "sensitive file": "sensitive-file",
    "sensitive file exposure": "sensitive-file",
    "info disclosure": "sensitive-file",
    "information disclosure": "sensitive-file",
    "exposure": "sensitive-file",
    "source-leak": "sensitive-file",
    "source leak": "sensitive-file",
    "auth bypass": "auth-bypass",
    "authentication bypass": "auth-bypass",
    "broken access control": "auth-bypass",
    "broken access": "auth-bypass",
    "bac": "auth-bypass",
    "forced browsing": "auth-bypass",
    "sql injection": "sqli",
    "sql-injection": "sqli",
    "blind sqli": "sqli",
    "bola": "idor",
    "insecure direct object reference": "idor",
    "broken object level authorization": "idor",
    "reflected xss": "xss",
    "stored xss": "xss",
    "dom xss": "xss",
    "cross-site scripting": "xss",
    "cross site scripting": "xss",
    "server-side request forgery": "ssrf",
    "server side request forgery": "ssrf",
    "xml external entity": "xxe",
    "command injection": "rce",
    "os command injection": "rce",
    "remote code execution": "rce",
    "log4j": "log4shell",
}


def normalize_class(name: str) -> str:
    """Đổi tên nhóm lỗi tự do về nhóm verifier chuẩn; không hỗ trợ thì trả chuỗi rỗng."""
    if not name:
        return ""
    key = " ".join(str(name).strip().lower().replace("_", " ").replace("-", " ").split())
    # Thử tên chuẩn có dấu gạch nối trước.
    canon_hyphen = key.replace(" ", "-")
    if canon_hyphen in REGISTRY:
        return canon_hyphen
    if key in REGISTRY:
        return key
    if key in _ALIASES:
        return _ALIASES[key]
    # Dự phòng khớp chuỗi con cho nhãn scanner dài, ví dụ reflected xss in q param.
    for alias, canon in _ALIASES.items():
        if alias in key:
            return canon
    for canon in REGISTRY:
        if canon.replace("-", " ") in key:
            return canon
    return ""


def verify_finding(finding: dict, scope_checker=None) -> VerifyResult:
    """Chuyển finding tới verifier theo nhóm. Dict cần vuln_class/vuln_type và các trường verifier yêu cầu như url, param, marker, danh tính hoặc oob_*. Nhóm không biết phải skipped, không được âm thầm coi đạt."""
    raw = finding.get("vuln_class") or finding.get("vuln_type") or ""
    canon = normalize_class(raw)
    if not canon:
        return skipped(str(raw) or "unknown", f"no verifier registered for class {raw!r}")
    fn = REGISTRY[canon]
    # oob.verify đọc vuln_class từ finding nên phải bảo đảm tên đã chuẩn hóa.
    enriched = dict(finding)
    enriched.setdefault("vuln_class", canon)
    if canon in ("ssrf", "xxe", "rce", "log4shell"):
        enriched["vuln_class"] = canon
    return fn(enriched, scope_checker=scope_checker)


__all__ = ["verify_finding", "REGISTRY", "normalize_class", "VerifyResult"]
