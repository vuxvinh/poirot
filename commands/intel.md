---
description: "Lấy thông tin phục vụ kiểm thử khi cần: CVE, báo cáo công khai, tính năng mới và ngữ cảnh từ hunt memory. Dùng learn.py và MCP HackerOne nếu có. Cú pháp: /intel target.com."
---

# /intel

Tổng hợp thông tin có thể chuyển thành giả thuyết kiểm thử, thay vì chỉ gom tin tức về mục tiêu.

## Trình tự xử lý

Chạy `learn.py` để tìm CVE/advisory theo công nghệ; lấy Hacktivity của chương trình, qua HackerOne MCP nếu đã kết nối; đối chiếu endpoint/CVE với hunt memory; rồi xếp thứ tự những mục chưa kiểm tra và gợi ý bước tiếp.

## Cách dùng

```
/intel target.com
```

## Đọc đầu ra

Đầu ra mẫu gồm cảnh báo CVE cần đối chiếu phiên bản, đường billing/invoice mới chưa có trong `tested_endpoints`, báo cáo HackerOne mới và ngày phiên gần nhất. Ví dụ `CVE-2026-XXXX` cùng các phiên bản Next.js trong nguồn là **placeholder minh họa**, không phải advisory thật đã được xác minh. Đừng dùng mẫu đó để kết luận phiên bản nào có lỗi.

Memory context giúp biết công nghệ đang ghi nhận và số CVE chưa thử. Tính năng mới là lý do ưu tiên đọc lại, không phải bằng chứng chưa được audit hay có lỗ hổng.

## Nguồn dữ liệu

| Nguồn | Nội dung | Xác thực theo nguồn mô tả |
|---|---|---|
| learn.py/NVD | CVE theo công nghệ | Không bắt buộc cho dữ liệu công khai; giới hạn API tùy dịch vụ |
| learn.py/GitHub Advisory | Thông báo bảo mật | Dữ liệu công khai |
| learn.py/HackerOne Hacktivity | Báo cáo đã công bố | Dữ liệu công khai |
| HackerOne MCP nếu có | Thống kê, chính sách công khai | Không cần tài khoản cho phần công khai |
| Hunt memory | Endpoint và thử nghiệm cũ | Tệp cục bộ |
