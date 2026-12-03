# Bản đồ kiến trúc poirot

## Ba lớp cần phân biệt

| Lớp | Thành phần | Vai trò |
|---|---|---|
| Giao tiếp | `poirot/`, `poirot/engine.py` | Nhận lệnh từ terminal và chọn tác vụ |
| Suy luận và hướng dẫn | `poirot/brain.py`, `poirot/agent.py`, `skills/`, `commands/`, `poirot/agents/` | Kết nối AI, chọn công cụ và diễn giải kết quả |
| Thực thi và lưu trữ | `poirot/tools/`, `poirot/memory/`, `poirot/mcp/` | Gửi phép thử, kiểm tra scope, quản lý bằng chứng và kết nối công cụ |

## Luồng CLI thông thường

```text
python -m poirot hunt <mục-tiêu>
  → poirot/__main__.py
  → poirot/engine.py: main() → cmd_hunt()
      → poirot/tools/recon_engine.sh
      → poirot/tools/vuln_scanner.sh (khi có dữ liệu recon)
      → brain.py: interpret_scan() hoặc analyze_recon()
```

`hunt` qua CLI này không mặc nhiên chạy toàn bộ bước xác minh và tạo báo cáo. Đọc `cmd_validate()` và `cmd_report()` để hiểu các lệnh tiếp theo. Kết quả phân tích AI cần đối chiếu bằng chứng thực tế.

## Đường command và agent

`commands/hunt.md` là tài liệu hướng dẫn môi trường AI gọi `poirot/tools/hunt.py`. Đây là bộ điều phối khác với `engine.py:cmd_hunt()`. Cờ dành cho chỉ dẫn thủ công trong command không nhất thiết là option của script.

`poirot-agent` gọi `poirot/agent.py`. Đọc `ToolDispatcher`, `ReActAgent` và `run_agent_hunt()` để hiểu vòng lặp chọn hành động, gọi công cụ và sử dụng bộ nhớ.

## Bố trí package lõi

`poirot/` là package thực thi duy nhất. `poirot/__main__.py` gọi trực tiếp engine hoặc agent; các công cụ và máy chủ MCP nằm dưới package này. Tool MCP dùng tiền tố `poirot_`, biến môi trường của toolkit dùng `POIROT_` và cấu hình provider nằm ở `~/.poirot/config.json`.

Các tệp hướng dẫn môi trường AI nằm ở gốc; tài liệu kỹ thuật nằm trong `docs/`.

## Lộ trình đọc mã

1. `poirot/__main__.py`: điểm vào và phiên bản poirot.
2. `poirot/engine.py`: parser, đường dẫn, cấu hình và hàm `cmd_*`.
3. `poirot/brain.py`: client AI và các tác vụ phân tích.
4. `poirot/tools/hunt.py`: điều phối pipeline theo đường script.
5. `poirot/tools/scope_checker.py`, `validate.py`, `verifier.py`: phạm vi và tiêu chí xác minh.
6. `poirot/memory/`: schema, journal, audit và bằng chứng.
7. Các test ứng với module đang đọc.

Với mỗi module, ghi lại: đầu vào, đầu ra, hàm gọi tới nó, công cụ nó gọi và đường dẫn dữ liệu. Đây là cách nối từng tệp thành luồng xử lý cụ thể.
