<a id="mcp-research-brief-poirot"></a>

# Ghi chú khảo sát MCP cho poirot

Đây là bản khảo sát từ nguồn chính thức ngày **2026-09-17**, phục vụ việc triển khai `poirot/mcp/poirot-mcp/`. Các nhận định về phiên bản và hiện trạng repo bên dưới phản ánh tài liệu tại thời điểm khảo sát.

<a id="protocol"></a>

## Giao thức

- Bản ổn định được tài liệu ghi nhận: `2026-07-28` — https://modelcontextprotocol.io/specification/2026-07-28.
- Cách giao tiếp mới không bắt tay phiên; thông tin phiên bản và khả năng nằm trong `_meta`.
- Cách cũ, từ `2025-11-25` trở về trước, dùng `initialize` / `initialized`.
- Cần hỗ trợ cả hai thế hệ giao tiếp; tài liệu ghi đây là mặc định của Python SDK v2.

<a id="transport"></a>

## Kênh truyền

Ưu tiên **stdio** cho Cursor, Claude Code, Codex và OpenCode: truyền JSON-RPC qua stdin/stdout, mỗi thông điệp trên một dòng. Không ghi văn bản ngoài MCP vào stdout; gửi log sang stderr.

Hủy yêu cầu bằng `notifications/cancelled` kèm `requestId`. Tham khảo: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio.

<a id="python-sdk"></a>

## Python SDK

| Thành phần | Thông tin được bản khảo sát ghi nhận |
|---|---|
| Gói | [`mcp`](https://pypi.org/project/mcp/), phiên bản 2.x. |
| Lớp sử dụng | `from mcp.server import MCPServer`. |
| Không dùng trong thiết kế này | `FastMCP`; bản khảo sát ghi lớp này đã bị bỏ trong v2. |
| Tài liệu | https://py.sdk.modelcontextprotocol.io/. |

```python
from mcp.server import MCPServer
from mcp.types import ToolAnnotations

mcp = MCPServer("poirot")

@mcp.tool(
    title="Example",
    annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False),
)
def example(query: str) -> str:
    """Tìm trong bộ nhớ cục bộ lưu các lần kiểm thử trước."""
    return f"results for {query}"
```

<a id="primitives"></a>

## Những loại tài nguyên giao thức cung cấp

| Loại | Phương thức |
|---|---|
| Công cụ | `tools/list`, `tools/call`. |
| Tài nguyên | `resources/list`, `resources/read`. |
| Prompt mẫu | `prompts/list`, `prompts/get`. |

Đầu ra có cấu trúc được mô tả bằng kiểu trả về, `outputSchema` và `structuredContent`. Với lỗi công cụ, dùng `isError: true` và giải thích đủ rõ để bên gọi biết cách xử lý.

<a id="annotations-ux-hints-only-—-not-a-security-boundary"></a>

## Annotation chỉ mô tả tính chất công cụ

| Thuộc tính JSON | Ý nghĩa |
|---|---|
| `readOnlyHint` | Không thay đổi môi trường. |
| `destructiveHint` | Có thể xóa hoặc ghi đè. |
| `idempotentHint` | Có thể gọi lặp lại an toàn theo cùng ý nghĩa thao tác. |
| `openWorldHint` | Có tương tác với bên ngoài. |

Những nhãn này giúp giao diện trình bày thông tin, không tạo ranh giới bảo mật. Máy chủ vẫn phải kiểm tra phạm vi và phê duyệt.

<a id="long-running-work"></a>

## Công việc chạy lâu

Tasks là phần mở rộng `io.modelcontextprotocol/tasks`, không phải tính năng lõi. Kiểm tra client có hỗ trợ trước; nếu không, dùng công cụ chạy đồng bộ kèm thông báo tiến độ. Chỉ dùng `tasks/cancel` khi hai bên đã thống nhất hỗ trợ phần mở rộng đó.

<a id="client-notes"></a>

## Lưu ý cho từng ứng dụng

| Ứng dụng | Ghi chú khảo sát |
|---|---|
| Cursor | Dùng stdio; có thể vẫn gửi `initialize` kiểu cũ nên cần SDK hỗ trợ hai thế hệ. |
| Claude Code | Mặc định stdio. |
| Codex | stdio. |
| OpenCode | stdio; một số cấu hình có HTTP/SSE. |

<a id="repo-findings-inspection"></a>

## Kết quả đọc repo tại thời điểm khảo sát

- Chưa có máy chủ MCP riêng của poirot; mới có cấu hình client Burp/Caido và CLI/API HackerOne.
- Đề xuất thêm `poirot/mcp/poirot-mcp/` cạnh các tích hợp đang có, không thay thế chúng.
- Công cụ chủ động phải đi qua `ScopeChecker` và `AutopilotGuard` của luồng agent, không gọi thẳng `engine.py` hoặc `hunt.py` để bỏ các lớp kiểm soát.
- Máy chủ tìm thấy chưa tự có quyền kiểm thử. RateLimiter đã có nhưng khi khảo sát chưa được gọi trong `check_request`.

<a id="anti-patterns"></a>

## Những cách triển khai cần tránh

- Làm theo hướng dẫn FastMCP không phù hợp với phiên bản SDK mà thiết kế này chọn.
- Chỉ hỗ trợ giao thức mới khi client còn dùng cách cũ.
- Gọi `print()` ra stdout khi dùng stdio.
- Coi annotation là cơ chế cấp quyền.
- Mặc định mọi client đều hỗ trợ Tasks.

<a id="urls"></a>

## Các liên kết tham khảo

- Đặc tả: https://modelcontextprotocol.io/specification/2026-07-28.
- Công cụ: https://modelcontextprotocol.io/specification/2026-07-28/server/tools.
- Hủy yêu cầu: https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/cancellation.
- Cơ chế tác vụ: https://modelcontextprotocol.io/extensions/tasks/overview.
- Lược đồ dữ liệu: https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/schema/2026-07-28/schema.ts.
- Bộ SDK Python: https://py.sdk.modelcontextprotocol.io/.
- Điểm mới của SDK: https://py.sdk.modelcontextprotocol.io/whats-new/.
