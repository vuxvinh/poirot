#!/usr/bin/env python3
"""Khởi động mục tiêu cục bộ có giao diện giống poirot.test.

Lệnh python3 serve.py được dùng cho ghi hình; đầu ra hiển thị không nhắc demo. Triển khai thực nằm ở demo/app.py. Chú thích nguồn gọi đây là mục tiêu cố ý có lỗi; trạng thái gia cố thực tế cần đối chiếu demo/app.py và benchmark của phiên bản đang dùng. Chỉ chạy trong môi trường thử nghiệm cục bộ.
"""

import os
import runpy

if __name__ == "__main__":
    # Mặc định tắt banner toolkit để thuận tiện ghi hình, trông như
    # server web thường. Đặt POIROT_QUIET=0 nếu muốn hiện lại banner.
    os.environ.setdefault("POIROT_QUIET", "1")
    runpy.run_module("demo.app", run_name="__main__")
