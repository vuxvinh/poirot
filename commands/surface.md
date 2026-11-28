---
description: "Xếp thứ tự những nơi nên kiểm tra trên mục tiêu từ dữ liệu recon và bộ nhớ các phiên trước. Gọi agent recon-ranker. Cú pháp: /surface target.com."
---

# /surface

Xem **bề mặt kiểm thử đã được ưu tiên**: endpoint nào nên bắt đầu, endpoint nào để sau và nơi nào hiện chưa đáng dành thời gian.

## Lệnh làm gì

Đọc `recon/<target>/` đã lưu, đọc pattern và endpoint đã thử trong hunt memory, rồi gọi `recon-ranker` để chia thành **P1** (bắt đầu), **P2** (sau P1), **Kill List** (bỏ qua ở phiên này). Đây là mức ưu tiên điều tra, không phải mức nghiêm trọng finding đã xác nhận.

## Cách dùng và điều kiện

```
/surface target.com
```

Chạy `/recon target.com` trước. Nếu chưa có dữ liệu, lệnh yêu cầu thực hiện recon.

## Cách đọc đầu ra mẫu

Ví dụ nguồn xếp `api.target.com/v2/users/{id}` ở P1 do có đối tượng người dùng, Express/PostgreSQL và mới xuất hiện 12 ngày; gợi ý đối chiếu ID qua GET/PUT/DELETE. GraphQL có introspection và 47 mutation cũng ở P1 để kiểm tra quyền field. Upload tại `cdn.target.com:8443/upload` ở P2 để xem phần mở rộng/nội dung tệp.

Kill List mẫu có host chỉ phục vụ CDN tĩnh và docs do bên thứ ba vận hành. Bộ nhớ có thể nhắc một target cùng công nghệ từng có method override ($800 trong ví dụ), đồng thời cho biết đã thử 3 endpoint, còn 5. Các số này là **đầu ra minh họa**, không phải kết quả đã chạy trên target.com.
