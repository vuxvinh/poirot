---
description: "Chạy Semgrep trên JavaScript/mã nguồn đã thu thập rồi đưa kết quả về mức nghiêm trọng và độ tin cậy của toolkit. Cú pháp: /sast <path> [--config p/xss,p/jwt] [--json]."
---

# /sast

SAST là phân tích tĩnh: đọc mã để tìm mẫu nguy hiểm mà chưa cần thực thi ứng dụng. Recon có thể tải bundle JS hoặc source bị lộ; lệnh này đưa các tệp đó qua Semgrep thay vì chỉ tìm chuỗi rồi đọc thủ công. Kết quả được chuẩn hóa để chuyển sang bước xác minh.

## Cách dùng

```
/sast recon/target.com/js/                 # Bộ rule bảo mật mặc định.
/sast app/ --config p/xss,p/jwt
/sast app.js --json
```

Gọi trực tiếp:

```bash
poirot/tools/sast_scan.py recon/target.com/js/
```

## Bộ quy tắc

Mặc định dùng Semgrep Registry: `p/security-audit`, `p/secrets`, `p/xss`, `p/sql-injection`, `p/command-injection`. Đổi bằng `--config`. Công cụ được đăng ký dạng `semgrep|sast` trong `poirot/tools/external_arsenal.sh`; khi thiếu Semgrep, lệnh in hướng dẫn cài rồi thoát.

## Ánh xạ mức độ

| Semgrep | Toolkit | Ghi chú |
|---|---|---|
| `ERROR` | HIGH | Mức do quy tắc gợi ý |
| `WARNING` | MEDIUM | Nâng HIGH với quy tắc SQLi/RCE/SSRF/secret/XXE/path traversal |
| `INFO` | INFORMATIONAL | Không tự là lỗ hổng |

## Độ tin cậy

Mọi kết quả SAST đều là **`POSSIBLE`**, không gắn `CONFIRMED`. Một sink đáng ngờ có thể nằm ở mã không đi tới, nhận dữ liệu đã kiểm tra hoặc thiếu điều kiện khai thác. Cần request/PoC lúc chạy chứng minh tác động trước khi báo cáo. `/validate` là nơi kiểm tra điều này.

Quy trình: `/recon` lấy JS/source → `/sast` lập danh sách sink ưu tiên → `/hunt` điều tra → `/validate` với PoC thật → `/report`. Dùng SAST để chọn nơi đọc và thử trước, không gửi nguyên cảnh báo làm báo cáo đã xác nhận.
