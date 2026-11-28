---
description: "Đọc gói PoC và kiểm chứng lại finding: chỉ PROVEN được chuyển sang báo cáo; REFUTED, UNPROVEN, INCONCLUSIVE được giữ lại. Cú pháp: /verify check <bundle-dir> [--marker \"signal\"] hoặc /verify sweep [root]."
---

# /verify

Đây là cửa kiểm tra giữa bằng chứng và báo cáo. Agent/scanner có thể khẳng định sai; lệnh đọc gói `/poc`, lấy lại response để kiểm tra tín hiệu và ghi `verification.json` cho bước report sử dụng.

## Vị trí trong quy trình

`/poc` tạo gói tái hiện → `/verify` kiểm chứng → `/report` chỉ nhận finding được đánh dấu reportable. Các công cụ khác như benchmark có thể đo kết quả cửa kiểm tra này.

## Cách dùng

```
/verify check findings/target.com-idor/evidence/F-12 --marker "victim@corp.com"
/verify sweep                       # Xác minh mọi gói bằng chứng dưới findings/.
/verify check <dir> --require-proof # Trả mã thoát 1 nếu chưa đủ điều kiện báo cáo, để chặn bước tiếp theo.
```

Gọi trực tiếp:

```bash
poirot/tools/verifier.py check <bundle-dir> --marker "signal-that-proves-the-bug"
poirot/tools/verifier.py sweep [root] --require-proof
```

## Bốn kết luận

| Nhãn | Điều kiện theo công cụ | Cho báo cáo |
|---|---|---|
| `PROVEN` | Marker có trong response gốc và vẫn có trong response mới | Có |
| `REFUTED` | Marker từng có nhưng không còn ở lần kiểm tra lại | Không |
| `UNPROVEN` | Thiếu bundle/marker, hoặc marker chưa có trong bản gốc | Không |
| `INCONCLUSIVE` | Không tới được endpoint, thiếu secret, method đổi trạng thái chưa được chạy lại hoặc host bị chặn | Không |

Chỉ **PROVEN** vượt cửa tự động. Không xác nhận được không được coi là “chắc có lỗi”. Tuy vậy marker phải được chọn sao cho thật sự chứng minh tác động: banner server hay chuỗi đầu vào bị phản chiếu không tự trở thành bằng chứng chỉ vì xuất hiện hai lần.

## Marker được tìm ở đâu

Tìm trong cả **header và body**, nên hỗ trợ tín hiệu ở Location, ACAO, Set-Cookie và cache, không chỉ nội dung trang. `--marker` được lưu thành `marker.txt` cạnh bundle, dùng lại cho các lần sau và luồng replay nguồn nhắc tới.

## Giới hạn khi chạy lại

- Bộ mở kết nối có cơ chế chống SSRF và kiểm tra ngay máy chủ đích ban đầu, gồm địa chỉ dịch vụ metadata, mạng riêng và địa chỉ vòng lặp nội bộ. Nếu gói bằng chứng bị sửa để trỏ tới localhost, kết quả vẫn là INCONCLUSIVE, tức chưa đủ cơ sở kết luận.
- PUT/DELETE/PATCH không chạy lại nếu thiếu `--confirm-unsafe`; giữ INCONCLUSIVE để tránh vô tình lặp thao tác có tác động.
- Secret đọc từ biến môi trường và không ghi vào verification.json.
- Lưu `rederived_sha256`, `rederived_status` để gắn kết luận với response đã lấy lại.
- `sweep --require-proof` trả exit code 1 nếu bất kỳ bundle nào chưa reportable; bỏ cờ để chỉ xem báo cáo tổng hợp.

Kết quả là kiểm tra tự động theo marker, cần được đọc cùng điều kiện tài khoản, scope và tác động của finding khi quyết định gửi.
