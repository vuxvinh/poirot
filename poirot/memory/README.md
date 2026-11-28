# Bộ nhớ qua các phiên kiểm thử

Bộ nhớ giúp mang kết quả, bài học và mẫu lỗi từ một phiên/mục tiêu sang lần sau, giảm việc lặp lại hướng đã bác bỏ và gợi ý kỹ thuật từng có hiệu quả.

| Module | Vai trò |
|:---|:---|
| `pattern_db.py` | Lưu/tìm mẫu lỗ hổng và kỹ thuật giữa các target |
| `audit_log.py` | Nhật ký request, giới hạn tốc độ, ngắt khi lỗi liên tiếp |
| `rotation.py` | Luân chuyển JSONL khi đạt 10 MB, giữ 3 backup, gọi khi ghi |
| `schemas.py` | Kiểm tra cấu trúc dữ liệu trước khi lưu |

Nguồn ghi vị trí cài `~/.claude/hunt-memory/` và quản lý qua `/memory-gc`. Các đường chạy khác có thể dùng hunt-memory tương đối hoặc POIROT_MEMORY_DIR; đặt đúng thư mục theo cấu hình để tránh tưởng dữ liệu bị mất khi đổi nơi chạy.
