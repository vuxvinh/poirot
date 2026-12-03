# Kết nối các ứng dụng AI với máy chủ MCP

Kênh giao tiếp chính là **stdio**: ứng dụng và máy chủ trao đổi dữ liệu qua luồng đầu vào, đầu ra của tiến trình. Tài liệu gốc dùng MCP SDK v2 hỗ trợ cả cách bắt tay của phiên bản cũ và cách giao tiếp mới.

| Ứng dụng | Cách cấu hình |
|---|---|
| Claude Code | Ghép nội dung `poirot/mcp/poirot-mcp/claude-config.json` vào mục `mcpServers`. |
| OpenCode | Ghép cấu hình mẫu trong `poirot/mcp/poirot-mcp/opencode-config.json` vào cấu hình của ứng dụng. |
| Cursor | Đặt `command` và `args` để chạy `python3 poirot/mcp/poirot-mcp/server.py`. |
| Codex | Khai báo lệnh khởi chạy theo cùng cách dùng stdio ở trên. |

Khởi chạy từ thư mục gốc của repo để các đường dẫn tương đối trỏ đúng vị trí. Kiểm tra môi trường bằng lệnh:

```bash
poirot mcp doctor
```

Không bật sẵn `POIROT_MCP_APPROVE=1` trong cấu hình dùng chung. Biến này liên quan đến việc cho phép công cụ thực hiện kiểm thử chủ động, nên không nên mặc định áp dụng cho mọi người dùng cấu hình.
