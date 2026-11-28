---
description: "Tiếp tục phiên kiểm tra trước: xem lịch sử, endpoint chưa thử và gợi ý từ bộ nhớ. Cú pháp: /pickup target.com."
---

# /pickup

Khôi phục ngữ cảnh để tiếp tục công việc trên một mục tiêu mà không phải đọc lại mọi kết quả từ đầu.

> Lệnh trước đây tên `/resume`; nguồn đổi sang `/pickup` vì resume là tên lệnh dành riêng của môi trường agent.

## Lệnh làm gì

1. Đọc hồ sơ `hunt-memory/targets/<target>.json`.
2. Hiển thị số phiên, finding, tiền thưởng và thời gian đã dành.
3. Liệt kê endpoint chưa thử từ recon gần nhất.
4. So bộ công nghệ với pattern DB để gợi ý kỹ thuật.
5. Cho chọn tiếp tục kiểm thử hoặc chạy lại recon vì bề mặt có thể đã đổi.

## Cách dùng

```
/pickup target.com
```

## Đầu ra minh họa

Nguồn ví dụ 3 phiên, lần cuối 24/03/2026, tổng 2 giờ, một IDOR đã xác nhận nhận $1.500. Ba đường chưa thử là `/api/v2/users/{id}/export`, `/share`, `/history`. Next.js/GraphQL/PostgreSQL khớp hai mục tiêu trước nên gợi ý kiểm tra introspection rồi quyền mutation.

Các lựa chọn mẫu: **r** tiếp tục endpoint chưa thử; **n** recon lại; **s** xem đầy đủ journal. Đây là dữ liệu minh họa cách trình bày, không phải lịch sử thực của máy bạn.

## Nếu chưa có lịch sử

Lệnh thông báo chưa có dữ liệu cho target và hướng dẫn chạy `/recon target.com` rồi `/hunt target.com`.
