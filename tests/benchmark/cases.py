"""Các ca đo recall trên mục tiêu mẫu."""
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
