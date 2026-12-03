# Các công việc và lịch sử xử lý

Danh sách này xuất phát từ rà soát thiết kế MCP-First Bionic Hunter ngày **2026-03-24** và các đợt rà soát sau đó. Bản gốc giữ cả mô tả vấn đề cũ lẫn ghi chú đã giải quyết; phần dưới trình bày chúng cùng nhau để dễ theo dõi, không coi ghi chú cũ là hiện trạng mới.

## TODO-1 — Bảo vệ thông tin xác thực của phiên: đã giải quyết 2026-04-02

**Vấn đề cũ:** khóa API, cookie và bearer token truyền qua `/hunt` hoặc `/autopilot` bằng biến Bash hay nhập trực tiếp có thể còn trong lịch sử hội thoại Claude Code. Người đọc được `~/.claude/projects/` có thể thấy thông tin truy cập tài khoản thật của mục tiêu.

**Cách xử lý được ghi nhận:** `poirot/tools/credential_store.py` đọc từ `.env` đã được gitignore. Giá trị không xuất hiện trong `repr()`/`str()`, có `get_masked()` để hiển thị đã che và `as_headers()` để tạo header. Có 15 bài trong `tests/test_credential_store.py`. Nguồn: rà soát kỹ thuật bên ngoài, 2026-03-24.

## TODO-2 — Giới hạn phương thức HTTP trong --yolo: đã giải quyết 2026-04-02

**Vấn đề cũ:** `/autopilot --yolo` có thể gửi PUT/DELETE/PATCH đến dữ liệu production; mục tiêu trong phạm vi không đồng nghĩa mọi thao tác phá hủy đều được cho phép.

**Cách xử lý:** lớp `SafeMethodPolicy` trong `poirot/memory/audit_log.py` mặc định cho GET/HEAD/OPTIONS. PUT/DELETE/PATCH/POST trả `require_approval`. Có thể cấu hình `safe_methods` hoặc tắt bằng `enabled=False`; 12 kiểm thử tại `tests/test_safe_method_policy.py`. Đã tích hợp vào `AutopilotGuard`.

Ghi chú trùng trong bản gốc còn dẫn phần Safety Rails của `poirot/agents/autopilot.md`: PUT/DELETE/PATCH cần người xác nhận trong --yolo với safe_methods_only. Mô tả vấn đề cũ được giữ như lịch sử từ rà soát 2026-03-24.

## TODO-3 — Tạm dừng khi lỗi liên tiếp: đã giải quyết 2026-04-02

**Vấn đề cũ:** lặp lại 403, 429 hoặc timeout mà không nghỉ có thể làm tốn yêu cầu và bị chặn IP.

**Cách xử lý:** `AutopilotGuard` trong `poirot/memory/audit_log.py` kết hợp `CircuitBreaker`, `RateLimiter` và `SafeMethodPolicy` qua `check_request()`. Kết quả có cấu trúc là `allow`, `block` hoặc `require_approval`; tự lấy host từ URL. Có 24 kiểm thử tại `tests/test_autopilot_guard.py`.

Ghi chú trong `poirot/agents/autopilot.md` nêu: sau 5 lỗi 403/429/timeout liên tiếp, chế độ paranoid/normal hỏi người dùng; yolo tự chờ 60 giây rồi bỏ qua host. Vấn đề ban đầu đến từ rà soát 2026-03-24.

## TODO-4 — Xác định đúng BASE_DIR của hunt.py: đã giải quyết 2026-04-16

Mô tả cũ lo `BASE_DIR` đi lên hai cấp khi `hunt.py` nằm ở gốc repo, khiến các thư mục công cụ, recon và findings trỏ sai, âm thầm lỗi hoặc ghi nhầm nơi.

Ghi chú xử lý giải thích `hunt.py` đã nằm trong `tools/`. `TOOLS_DIR = dirname(abspath(__file__))` và `BASE_DIR = dirname(TOOLS_DIR)` trỏ đúng gốc repo; đã kiểm tra BASE_DIR khớp. Bản gốc dẫn dòng 25–26 của `poirot/tools/hunt.py` và ghi rõ giả định về vị trí tệp trong mô tả cũ không đúng. Nguồn vấn đề: rà soát 2026-03-24.

## TODO-6 — Tự ghi tóm tắt khi kết thúc phiên: đã giải quyết 2026-04-16

Trước đây, chỉ `/remember` ghi vào bộ nhớ; người dùng dễ quên nên thông tin không quay lại hỗ trợ lần kiểm thử sau. Bản gốc ước lượng tỷ lệ dùng thủ công khoảng 10%.

Đã thêm `make_session_summary_entry()` ở `poirot/memory/schemas.py` và `log_session_summary()` ở `poirot/memory/hunt_journal.py`. `poirot/agents/autopilot.md` và `commands/hunt.md` hướng dẫn gọi lúc kết thúc. Bản ghi có nhãn `auto_logged` và `session_summary`; lỗi ghi không làm hỏng cả phiên.

Nội dung tối thiểu: mục tiêu, `action=hunt`, danh sách endpoint đã thử, nhóm lỗi đã kiểm tra và `result=session_summary`, ghi qua `HuntJournal.append()`. Người dùng vẫn có thể thêm ghi chú chi tiết về thưởng, kỹ thuật và nhãn bằng `/remember`. Nguồn: /autoplan review 2026-04-16.

## TODO-7 — Xoay và dọn tệp bộ nhớ: đã giải quyết 2026-04-30

Vấn đề là `journal.jsonl`, `patterns.jsonl` và `audit.jsonl` tăng không giới hạn; audit có thể vượt 100 MB sau vài tháng và chứa lịch sử URL đầy đủ.

`poirot/memory/rotation.py` đã bổ sung xoay JSONL ở ngưỡng 10 MB, giữ 3 bản sao, dùng `fcntl.LOCK_EX`. Được nối vào `AuditLog.log()` và `PatternDB.save()` để tự xoay khi ghi. `poirot/tools/memory_gc.py` và `commands/memory-gc.md` hỗ trợ xem tình trạng, xoay thủ công hoặc xóa bản sao. Có 22 kiểm thử tại `tests/test_rotation.py`. Nguồn: /autoplan review 2026-04-16.

## TODO-8 — Bổ sung kiểm thử: đã giải quyết một phần

Bốn khoảng trống được ghi nhận:

1. **Đã có:** kiểm thử ghi đồng thời vào AuditLog, 2 trường hợp ở `test_rotation.py::TestConcurrentWrites` ngày 2026-04-30. HuntJournal đã bị bỏ trong commit `97d4efb` nên phần đó không còn áp dụng.
2. **Còn chờ:** kiểm thử tích hợp toàn luồng recon → rank → hunt → validate → report.
3. **Đã có:** kiểm thử truyền lỗi OSError khi đầy đĩa ở `test_rotation.py::TestDiskFullPropagation` ngày 2026-04-30.
4. **Đã có:** kiểm thử `PatternDB.save()` với 10.000 mục tại `test_pattern_db.py::TestPatternPerformance` ngày 2026-05-01; tìm ra lỗi hiệu năng O(n²), đã sửa bằng chỉ mục chống trùng trong RAM.

Bản gốc đánh giá kiểm thử đơn vị đã khá tốt, 2.766 dòng trên 15 tệp, nhưng các tình huống này liên quan đến lỗi vận hành thực tế. Nguồn: /autoplan review 2026-04-16.

## TODO-5 — Thống nhất định dạng recon và hỗ trợ dữ liệu cũ: đã giải quyết 2026-04-02

Vấn đề cũ là `recon_engine.sh` ghi cấu trúc thư mục lồng nhau trong khi `recon-agent.md` mong tệp phẳng, khiến các bên đọc dữ liệu không thống nhất.

`poirot/tools/recon_adapter.py` đã thêm `ReconAdapter` ưu tiên định dạng lồng nhau chuẩn, có đường dự phòng để đọc tệp phẳng. `normalize()` tạo các mục còn thiếu mà brain.py cần: `priority/`, `api_specs/`, `urls/graphql.txt`, `resolved.txt`; dựng `prioritized_hosts.json` và `attack_surface.md` từ dữ liệu thật. Có 31 bài trong `tests/test_recon_adapter.py`.

Ghi chú bổ sung mô tả `load_recon()` tự nhận dạng hai định dạng rồi trả `ReconData` thống nhất, còn `normalize_to_nested()` chuyển dữ liệu cũ. Các bên đọc như recon-ranker và memory phải đi qua adapter thay vì tự đọc tệp. Nguồn vấn đề: rà soát kỹ thuật bên ngoài ngày 2026-03-24.
