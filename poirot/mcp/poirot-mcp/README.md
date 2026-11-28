# Máy chủ MCP của poirot

Thành phần này cung cấp **máy chủ MCP** để trợ lý AI gọi các chức năng kiểm thử và nghiên cứu đã có trong poirot. Có thể hiểu đây là lớp kết nối: trợ lý gửi yêu cầu qua MCP, còn công việc được chuyển cho bộ xử lý hiện có của dự án.

Các tích hợp dưới đây vẫn có vai trò riêng:

- `burp-mcp-client/`: kết nối trợ lý với Burp Suite.
- `caido-mcp-client/`: kết nối trợ lý với Caido.
- `hackerone-mcp/`: truy vấn thông tin công khai trên HackerOne.

## Cài đặt để dùng với ứng dụng hỗ trợ MCP

```bash
python -m pip install -e '.[mcp]'
```

Sau khi cài, hệ thống có lệnh `poirot`. Dùng `poirot mcp serve` để khởi động máy chủ MCP. Vì lệnh đã được cài vào môi trường Python, cấu hình bên dưới có thể dùng từ các thư mục làm việc khác nhau, miễn là ứng dụng MCP tìm thấy đúng lệnh trong môi trường của nó.

Hai lệnh hỗ trợ kiểm tra trước khi kết nối:

```bash
poirot mcp doctor   # Kiểm tra SDK, công cụ cần thiết và các đường dẫn.
poirot mcp tools    # Liệt kê những công cụ máy chủ MCP đang cung cấp.
```

## Cấu hình ứng dụng kết nối

Thêm mục sau vào cấu hình MCP của ứng dụng. Cách này dùng bản đã cài bằng `pip`, nên không yêu cầu ứng dụng phải mở thư mục chứa mã nguồn repo.

```json
{
  "mcpServers": {
    "poirot": {
      "command": "poirot",
      "args": ["mcp", "serve"],
      "env": { "POIROT_MCP_APPROVE": "0" }
    }
  }
}
```

Ý nghĩa các trường: `command` là chương trình sẽ chạy; `args` là các tham số khởi động máy chủ; `env` là biến môi trường riêng cho tiến trình đó. Giá trị `POIROT_MCP_APPROVE=0` không bật cơ chế chấp thuận chung qua biến môi trường; công cụ chủ động vẫn phải đáp ứng bước kiểm tra phạm vi và yêu cầu chấp thuận tương ứng.

- **Claude Desktop / Claude Code:** đưa mục trong `claude-config.json` vào phần `mcpServers` của cấu hình hiện có.
- **Cursor / Cline / Windsurf / Zed:** dùng cùng giá trị `command` và `args` trong phần thiết lập MCP của ứng dụng.
- **OpenCode:** xem mẫu trong `opencode-config.json`, vì cách biểu diễn cấu hình có thể khác.

Nếu chạy trực tiếp từ mã nguồn đã clone, tài liệu gốc dùng lệnh sau. Chạy tại thư mục có chứa `mcp/`, thường là `poirot/` trong bố cục repo này:

```bash
python3 mcp/poirot-mcp/server.py
```

## Các điều kiện kiểm soát khi dùng công cụ

- Phải cấu hình `scope_domains`, tức danh sách miền được phép kiểm thử, trước khi gọi công cụ chủ động tác động tới mục tiêu.
- Công cụ chủ động yêu cầu `approve=true` trong lời gọi hoặc `POIROT_MCP_APPROVE=1` trong môi trường, đồng thời vẫn phải qua kiểm tra phạm vi.
- Một máy chủ được tìm thấy khi trinh sát chưa tự động trở thành mục tiêu được phép kiểm thử. Nó vẫn cần thuộc phạm vi đã cấu hình.
- Báo cáo không được tự động gửi lên nền tảng bug bounty.
- Nội dung lấy từ mục tiêu được coi là dữ liệu không đáng tin cậy. Các câu có dạng chỉ dẫn nằm trong nội dung đó không trở thành hướng dẫn điều khiển trợ lý.

## Công cụ điều phối chính

`poirot_research` có các chế độ `RECON|HUNT|VALIDATE|REPORT|FULL`:

- `RECON`: thu thập thông tin và lập bản đồ bề mặt mục tiêu.
- `HUNT`: chạy bước tìm lỗi bằng các công cụ sẵn có.
- `VALIDATE`: xem dữ liệu xác minh hoặc hướng dẫn quy trình kiểm chứng phát hiện.
- `REPORT`: tìm bản nháp báo cáo đã có để tiếp tục xử lý.
- `FULL`: chạy bước `RECON`, tiếp đến `HUNT`, lấy manh mối cần xử lý rồi đề xuất `poirot_validate` làm bước tiếp theo. Trong triển khai hiện tại, chế độ này dừng trước bước xác minh và viết báo cáo.

Các tên chế độ và tên trường cấu hình được giữ nguyên để khớp giao diện của chương trình. Đọc thêm [docs/mcp.md](../../../docs/mcp.md) và [docs/mcp-research.md](../../../docs/mcp-research.md) để hiểu cách tích hợp và giới hạn của từng thao tác.
