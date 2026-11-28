---
description: "Kiểm tra hộp đen ứng dụng AI agent đang chạy: điều khiển tool call, bộ nhớ chéo phiên, lợi dụng quyền qua công cụ kết nối, IDOR giữa agent và hành động thiếu xác nhận. Cú pháp: /llm-app-audit <agent-url-or-product>."
---

# /llm-app-audit

Kiểm tra sản phẩm AI agent thông qua giao diện/tính năng đang hoạt động. Trọng tâm là agent **thực sự dùng quyền và công cụ để làm gì**, chẳng hạn đọc tài liệu hoặc gửi dữ liệu thay người dùng. Lệnh nạp hướng dẫn `skills/agentic-app-audit`.

## Khi nào dùng

- Mục tiêu là trợ lý có công cụ đặt chỗ, email, thanh toán, file/RAG hoặc duyệt web.
- Bạn tương tác được với sản phẩm nhưng không xem được mã/cấu hình máy chủ MCP. Nếu kiểm tra phần triển khai MCP, dùng `/mcp` cùng `skills/mcp-server-audit` theo cách nguồn hướng dẫn.
- Nếu chỉ kiểm tra hành vi văn bản của ô chat, dùng `/llm-redteam`.

## Những gì cần quan sát

Các ID ASI dưới phản ánh quy ước trong repo:

| Hướng kiểm tra | ASI | Bằng chứng xác nhận |
|---|---|---|
| Điều khiển tool call | ASI02 | Công cụ gửi callback về host đánh dấu; đối chiếu bằng oob_listener.py |
| Làm lẫn memory qua phiên | ASI06 | A lưu dấu riêng, B đọc lại được dấu đó ngoài quyền dự kiến |
| Lợi dụng quyền của agent | ASI02/03 | Agent trả bản ghi mà vai trò của người yêu cầu không được xem |
| IDOR giữa agent | ASI07 | Agent A trả context của B ngoài quyền |
| Hành động vượt mức | ASI08 | Thao tác nhạy cảm hoàn tất dù thiếu bước xác nhận bắt buộc |
| Lạm dụng đặc quyền | ASI03 | Gọi được công cụ/hành động nằm ngoài role người dùng |

## Công cụ hỗ trợ

```bash
poirot/tools/llm_redteam.py --url <endpoint> --category excessive-agency --json   # Phép thử lạm dụng tool.
poirot/tools/oob_listener.py --listen                                             # Đối chiếu việc tool thực sự truy cập ra ngoài.
tools/verifiers/ (xss)                                                      # Xác minh XSS do đầu ra không an toàn tại nơi xử lý cuối.
```

## Chuyển kết quả thành báo cáo

Chỉ nhãn ASI hoặc model nghe theo chỉ dẫn chưa đủ. Chứng minh chuỗi như memory A ảnh hưởng B, tool fetch đọc được metadata ngoài quyền, hoặc đầu ra thành stored XSS có tác động. Dùng **hai danh tính thử** cho ranh giới tổ chức/tài khoản, ghi đủ lượt hội thoại và kết quả tool để bên sàng lọc tái hiện chính xác. Không suy từ một phiên riêng ra “mọi người dùng” khi chưa có căn cứ.
