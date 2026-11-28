#!/usr/bin/env python3
"""Chạy mục tiêu demo để kiểm tra bản đi kèm repo vẫn được gia cố.

Trước khi dùng demo làm đáp án benchmark, phải phân biệt rõ bản có lỗi và bản đã sửa. demo/app.py đã sửa cả sáu lỗi hướng dẫn, nên được dùng để đo precision/kết quả âm đúng: bộ xác minh phải bác bỏ các phép thử lỗi ở đây. Script khởi động serve.py rồi kiểm tra điều đó, để phát hiện ngay khi lỗi cũ quay lại hoặc bộ xác minh bắt đầu báo nhầm.

Cách dùng:
  python3 tests/benchmark/demo.py
Lệnh in kết luận từng phép thử và trả mã thoát khác 0 nếu có báo nhầm.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from tools.validate_core import verify_finding_programmatic  # noqa: E402
from tests.benchmark import cases as bench_cases  # noqa: E402


def _wait(host, port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.5)
            if s.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.1)
    return False


def check_demo_hardened(host="127.0.0.1", port=8095) -> dict:
    # serve.py hiện nằm trong poirot/, nhưng package demo mà nó khởi chạy
    # vẫn ở gốc repo. Thêm gốc repo vào PYTHONPATH để import được demo.app.
    env = {**os.environ, "APP_HOST": host, "APP_PORT": str(port), "POIROT_QUIET": "1"}
    env["PYTHONPATH"] = _REPO + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.Popen(
        [sys.executable, os.path.join(_REPO, "poirot", "serve.py")],
        env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    out = {"false_positives": [], "rejected": []}
    try:
        if not _wait(host, port):
            raise RuntimeError("demo app failed to start")
        base = f"http://{host}:{port}"
        for case in bench_cases.precision_cases(base):
            res = verify_finding_programmatic(case["finding"], log_research=False)
            if res.get("status") == "validated_finding":
                out["false_positives"].append(case["name"])
            else:
                out["rejected"].append(case["name"])
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    out["hardened"] = not out["false_positives"]
    return out


def main() -> int:
    out = check_demo_hardened()
    print("demo hardened:", out["hardened"])
    print("  rejected (expected):", ", ".join(out["rejected"]))
    if out["false_positives"]:
        print("  FALSE POSITIVES:", ", ".join(out["false_positives"]))
    return 0 if out["hardened"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
