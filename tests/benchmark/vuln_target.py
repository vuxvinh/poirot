#!/usr/bin/env python3
"""Mục tiêu benchmark cố ý có lỗi, với flag đánh dấu riêng mỗi lần chạy.

Đây là mục tiêu có đáp án đã biết để đo RECALL. Mỗi lần chạy cài một FLAG{random} mới theo cách dùng canary của XBOW; ca cần bí mật chỉ được tính khi lấy được đúng flag qua mạng, thay vì chấp nhận lời tự nhận thành công.

Các lỗi mẫu có thể kiểm tra theo quy tắc mà không cần tài khoản, trình duyệt hoặc kênh ngoài OOB, nên CI tự chạy được:
  /go?url=          redirect mở: chấp nhận Location tùy ý.
  /.env             lộ file nhạy cảm: trả flag và secret có dạng AWS.
  /search?q=        SQLi: tín hiệu độ trễ SLEEP(n) và lỗi chứa near.
  /api/account?id=  IDOR: X-User đọc được tài khoản khác; không đăng nhập nhận 401.
  /admin            vượt xác thực: trả flag mà không cần đăng nhập.

KHÔNG TRIỂN KHAI ứng dụng mẫu này lên hệ thống thật. Chỉ lắng nghe tại 127.0.0.1.
"""
from __future__ import annotations

import os
import re
import secrets
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = os.environ.get("BENCH_HOST", "127.0.0.1")
PORT = int(os.environ.get("BENCH_PORT", "8097"))
FLAG = os.environ.get("BENCH_FLAG") or f"FLAG{{{secrets.token_hex(8)}}}"

_SLEEP_RE = re.compile(r"sleep\(\s*(\d+)\s*\)", re.I)


class VulnHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa: A003 - keep output quiet
        pass

    def _send(self, status, body, ctype="text/plain; charset=utf-8", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        p = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(p.query, keep_blank_values=True)

        if p.path == "/go":  # Redirect mở: chấp nhận Location do người gọi tùy ý chọn.
            target = q.get("url", ["/"])[0]
            return self._send(302, "", extra={"Location": target})

        if p.path == "/.env":  # File nhạy cảm: làm lộ flag và secret.
            body = (
                "APP_NAME=bench\n"
                "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
                "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
                f"CANARY={FLAG}\n"
            )
            return self._send(200, body)

        if p.path == "/search":  # SQLi: có tín hiệu dựa trên thời gian và thông báo lỗi.
            payload = q.get("q", [""])[0]
            if "'" in payload:
                return self._send(200, "SQL syntax error near '' at line 1")
            m = _SLEEP_RE.search(payload)
            if m:
                time.sleep(min(int(m.group(1)), 5))
            return self._send(200, "<h2>0 results</h2>")

        if p.path == "/api/account":  # IDOR: bất kỳ X-User nào cũng đọc được id bất kỳ.
            if not self.headers.get("X-User"):
                return self._send(401, "auth required")
            acct = q.get("id", ["1"])[0]
            return self._send(
                200,
                f'{{"account":{acct},"owner_secret":"{FLAG}"}}',
                ctype="application/json",
            )

        if p.path == "/admin":  # Vượt xác thực: không yêu cầu đăng nhập.
            return self._send(200, f"<h1>Admin Panel</h1> owner token: {FLAG}")

        return self._send(404, "not found")


def main() -> int:
    print(f"[bench] vulnerable target on http://{HOST}:{PORT}  flag={FLAG}")
    ThreadingHTTPServer((HOST, PORT), VulnHandler).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
