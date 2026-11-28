# Tích hợp MCP

MCP (Model Context Protocol) là giao thức để ứng dụng AI kết nối với công cụ/dữ liệu do server cung cấp. Các thư mục ở đây nối toolkit với MCP hoặc với proxy/API bên ngoài.

| Thành phần | Mục đích |
|:---|:---|
| `poirot-mcp/` | Server gốc của repo: đưa scope→recon→hunt→validate→report ra MCP, dùng lại engine hiện có |
| `burp-mcp-client/` | Kết nối proxy Burp Suite |
| `caido-mcp-client/` | Kết nối proxy Caido |
| `hackerone-mcp/` | Helper CLI/thư viện cho dữ liệu công khai HackerOne |

```bash
python -m pip install -e .
poirot mcp doctor
poirot mcp serve
```

Đọc `docs/mcp.md` và cấu hình mẫu trong từng thư mục để biết cách ghép vào client. Cấu hình là mã máy đọc nên tên khóa, command và args phải giữ đúng.
