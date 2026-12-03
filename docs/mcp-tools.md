# Danh sách công cụ MCP

Bảng dưới đây cho biết tính chất của từng công cụ và có cần kiểm tra phạm vi hoặc phê duyệt trước khi chạy hay không.

- **Chủ động:** thực hiện thao tác kiểm thử đối với mục tiêu.
- **Chỉ đọc:** đọc thông tin hoặc kết quả đã có.
- **Có điều kiện:** chỉ chạy sau khi đáp ứng các bước kiểm soát liên quan.
- **Tại máy:** thao tác trên dữ liệu cục bộ.
- **Đọc bên ngoài:** lấy thông tin từ một dịch vụ bên ngoài.

| Công cụ | Tính chất | Kiểm tra phạm vi | Cần phê duyệt |
|---|---|---|---|
| `poirot_research` | Chủ động | Có | Có |
| `poirot_scope_check` | Chỉ đọc | — | — |
| `poirot_get_scope` | Chỉ đọc | — | — |
| `poirot_recon` | Chủ động | Có | Có |
| `poirot_attack_surface` | Chỉ đọc | — | — |
| `poirot_subdomains` | Chỉ đọc | — | — |
| `poirot_endpoints` | Chỉ đọc | — | — |
| `poirot_parameters` | Chỉ đọc | — | — |
| `poirot_hunt` | Chủ động | Có | Có |
| `poirot_hunt_class` | Chủ động | Có | Có |
| `poirot_list_findings` | Chỉ đọc | — | — |
| `poirot_get_finding` | Chỉ đọc | — | — |
| `poirot_validate` | Có điều kiện | Có | Có |
| `poirot_get_validation` | Chỉ đọc | — | — |
| `poirot_generate_report` | Chỉ đọc | — | — |
| `poirot_get_report` | Chỉ đọc | — | — |
| `poirot_get_evidence` | Chỉ đọc | — | — |
| `poirot_memory_*` | Chỉ đọc | Lọc theo mục tiêu | — |
| `poirot_leads` / `next` / `update` | Tại máy | — | — |
| `poirot_program*` | Đọc bên ngoài | — | — |

Để xem danh sách do phiên bản đang chạy cung cấp, dùng `poirot mcp tools`.

Các công cụ này sử dụng lại những thành phần sẵn có: `poirot/tools/recon_engine.sh`, `poirot/tools/hunt.py`, `poirot/tools/validate.py`, `poirot/tools/lead_board.py`, `memory/*` và `poirot/mcp/hackerone-mcp/`.
