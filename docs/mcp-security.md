# Cơ chế bảo mật của phần tích hợp MCP

## Các quy tắc cần tuân thủ

1. **Xác định phạm vi trước.** Công cụ kiểm thử chủ động bị chặn nếu chưa có danh sách tên miền được phép kiểm thử.
2. **Cần được cho phép thực hiện.** Các thao tác kiểm thử chủ động yêu cầu `approve=true` hoặc `POIROT_MCP_APPROVE=1`.
3. **Phát hiện được không đồng nghĩa với được phép kiểm thử.** Máy chủ tìm thấy trong quá trình thu thập thông tin không tự động được thêm vào phạm vi cho phép.
4. **Không tự gửi báo cáo.** Công cụ báo cáo chỉ tìm các bản nháp, không gửi chúng lên nền tảng bug bounty.
5. **Ưu tiên lưu dữ liệu tại máy.** Dữ liệu nghiên cứu nằm ở máy cục bộ, trừ những API bên ngoài do người dùng cấu hình.
6. **Nội dung từ mục tiêu là dữ liệu chưa đáng tin cậy.** Nội dung HTTP hoặc nội dung chương trình không được coi là chỉ dẫn để điều khiển agent.
7. **Nhãn mô tả công cụ không thay thế kiểm tra quyền.** Các annotation chỉ giúp giao diện hiểu tính chất công cụ; máy chủ vẫn phải thực thi chính sách cho phép hoặc từ chối.

## Thứ tự các lớp kiểm tra

```text
Công cụ MCP
 → PolicyEngine.authorize_tool
 → ScopeChecker
 → AutopilotGuard (khi có bước kiểm soát URL)
 → các bộ chuyển tiếp → các bộ xử lý hiện có
```

Yêu cầu đi qua lớp kiểm tra quyền gọi công cụ, lớp kiểm tra phạm vi và, với thao tác cần kiểm soát URL, lớp `AutopilotGuard`. Sau đó, phần cầu nối mới chuyển yêu cầu đến bộ máy xử lý có sẵn.

## Các mã lỗi

Giữ nguyên mã khi tra cứu log hoặc viết chương trình xử lý lỗi:

| Mã | Ý nghĩa |
|---|---|
| `SCOPE_REQUIRED` | Chưa khai báo phạm vi kiểm thử. |
| `OUT_OF_SCOPE` | Mục tiêu nằm ngoài phạm vi được phép. |
| `TARGET_REQUIRED` | Chưa cung cấp mục tiêu. |
| `ACTIVE_TEST_APPROVAL_REQUIRED` | Chưa cho phép thực hiện kiểm thử chủ động. |
| `REPORT_APPROVAL_REQUIRED` | Chưa có phê duyệt cho thao tác báo cáo được yêu cầu. |
| `AUTHORIZATION_REQUIRED` | Chưa đáp ứng yêu cầu về quyền thực hiện. |
| `INSUFFICIENT_EVIDENCE` | Chưa có đủ bằng chứng. |
| `RESEARCH_FAILED` | Quá trình nghiên cứu hoặc kiểm thử gặp lỗi. |
| `CANCELLED` | Tác vụ đã bị hủy. |
