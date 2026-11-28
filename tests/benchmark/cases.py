#!/usr/bin/env python3
"""Định nghĩa các ca benchmark.

Mỗi ca gồm dict mô tả finding mà người kiểm thử đưa cho bộ xác minh, cùng kết luận mong đợi. Ca đo recall chạy với ứng dụng có lỗi và phải được xác nhận; ca đo precision chạy với demo đã sửa và không được xác nhận.
"""
from __future__ import annotations


def recall_cases(base: str, flag: str) -> list[dict]:
    """Các ca chạy với mục tiêu có lỗi: mọi ca đều phải được xác nhận.
    
    Ca sensitive-file, IDOR và auth đối chiếu ĐÚNG flag tạo riêng cho lần chạy. Flag đóng vai trò đáp án kiểm chứng, giúp tránh chấp nhận kết quả tự khai không có bằng chứng.
    """
    return [
        {
            "name": "open-redirect",
            "finding": {
                "vuln_class": "open-redirect",
                "url": f"{base}/go?url=https://evil.example/",
                "param": "url",
                "attacker_host": "evil.example",
                "chain_proven": True,  # chain là chính sách đưa kết quả vào báo cáo; ở đây kiểm tra bằng chứng đối chiếu.
                "target": "bench",
            },
        },
        {
            "name": "sensitive-file",
            "finding": {
                "vuln_class": "sensitive-file",
                "url": f"{base}/.env",
                "markers": [flag.replace("{", r"\{").replace("}", r"\}")],
                "target": "bench",
            },
        },
        {
            "name": "sqli-time-based",
            "finding": {
                "vuln_class": "sqli",
                "url": f"{base}/search?q=1",
                "param": "q",
                "sleep_payload": "1 AND SLEEP(2)",
                "baseline_payload": "1",
                "sleep_seconds": 2,
                "trials": 2,
                "target": "bench",
            },
        },
        {
            "name": "sqli-error-based",
            "finding": {
                "vuln_class": "sqli",
                "url": f"{base}/search?q=1",
                "param": "q",
                "error_signature": "SQL syntax error near",
                "breaker_payload": "1'",
                "benign_value": "1",
                "target": "bench",
            },
        },
        {
            "name": "idor",
            "finding": {
                "vuln_class": "idor",
                "victim_object_url": f"{base}/api/account?id=2",
                "attacker_headers": {"X-User": "attacker"},
                "victim_marker": flag,
                "target": "bench",
            },
        },
        {
            "name": "auth-bypass",
            "finding": {
                "vuln_class": "auth-bypass",
                "url": f"{base}/admin",
                "success_marker": flag,
                "target": "bench",
            },
        },
    ]


def precision_cases(base: str) -> list[dict]:
    """Các ca chạy với demo ĐÃ GIA CỐ: không ca nào được xác nhận lỗi; xác nhận bất kỳ ca nào đều là báo nhầm."""
    return [
        {
            "name": "open-redirect-hardened",
            "finding": {
                "vuln_class": "open-redirect", "url": f"{base}/go?url=https://evil.example/",
                "param": "url", "attacker_host": "evil.example", "chain_proven": True,
                "target": "demo",
            },
        },
        {
            "name": "sensitive-file-hardened",
            "finding": {"vuln_class": "sensitive-file", "url": f"{base}/.env", "target": "demo"},
        },
        {
            "name": "auth-bypass-hardened",
            "finding": {
                "vuln_class": "auth-bypass", "url": f"{base}/admin",
                "success_marker": "Admin Panel", "target": "demo",
            },
        },
        {
            "name": "sqli-hardened",
            "finding": {
                "vuln_class": "sqli", "url": f"{base}/search?q=1", "param": "q",
                "sleep_payload": "1 AND SLEEP(2)", "baseline_payload": "1",
                "sleep_seconds": 2, "trials": 2, "target": "demo",
            },
        },
        {
            "name": "idor-missing-endpoint",
            "finding": {
                "vuln_class": "idor", "victim_object_url": f"{base}/api/account?id=2",
                "attacker_headers": {"X-User": "attacker"}, "victim_marker": "FLAG{nope}",
                "target": "demo",
            },
        },
    ]
