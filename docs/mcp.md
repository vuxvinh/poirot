# Dùng poirot qua MCP

MCP là giao thức giúp ứng dụng AI gọi những công cụ do một dịch vụ cung cấp. Phần tích hợp trong repo cho phép AI agent sử dụng trực tiếp các chức năng của poirot.

Luồng sử dụng được tổ chức như sau:

```text
Trợ lý AI
   ↓
Máy chủ MCP của poirot
   ↓
Phạm vi → Trinh sát → Tìm lỗi → Xác minh → Báo cáo → Ghi nhớ
```

Trong sơ đồ, các bước lần lượt là: kiểm tra phạm vi được phép, thu thập thông tin, tìm lỗi, xác minh, viết báo cáo và lưu lại kết quả. MCP đóng vai trò **cầu nối đến bộ máy xử lý sẵn có của repo**; nó không tạo ra một công cụ quét độc lập khác.

## Bắt đầu sử dụng

```bash
python -m pip install -e '.[mcp]'
poirot mcp doctor
poirot mcp serve
```

Dùng `doctor` để kiểm tra môi trường và `serve` để khởi chạy máy chủ MCP. Các tệp cấu hình mẫu dành cho ứng dụng kết nối gồm:

- Claude: `poirot/mcp/poirot-mcp/claude-config.json`.
- OpenCode: `poirot/mcp/poirot-mcp/opencode-config.json`.

## Tài liệu liên quan

- [mcp-research.md](mcp-research.md): ghi chú về giao thức và SDK tại thời điểm khảo sát.
- [mcp-tools.md](mcp-tools.md): danh sách công cụ và các yêu cầu về phạm vi, phê duyệt.
- [mcp-security.md](mcp-security.md): cách kiểm soát phạm vi, quyền thực hiện và tách biệt dữ liệu.
- [mcp-clients.md](mcp-clients.md): cách kết nối từ Cursor, Claude Code, Codex và OpenCode.

## Các tích hợp khác trong repo

Cấu hình dành cho Burp, Caido và HackerOne trong `mcp/` vẫn là các tích hợp riêng. Việc bổ sung máy chủ MCP của poirot không thay thế chúng.
