---
description: "Sàng lọc nhanh finding bằng 7 câu hỏi trước khi viết báo cáo. Dùng cho quyết định tiếp tục hay loại giả thuyết; nhẹ hơn /validate. Cú pháp: /triage."
---

# /triage

Quyết định một manh mối đã đủ đáng để tiếp tục xác minh hay chưa. Dùng trước khi viết báo cáo; nếu qua, chuyển `/validate` để kiểm tra đầy đủ rồi `/report`.

## Cách dùng

```
/triage
```

Mô tả một câu có hành động và kết quả, ví dụ “đổi user_id ở /api/orders/{id} làm A đọc đơn hàng B”, “/api/export trả dữ liệu khi không có auth” hoặc “host do tôi chọn đi vào link email reset”.

## Bảy câu hỏi nhanh

1. Có request/response thực tế chứng minh ngay không, hay mới cần đọc thêm mã?
2. Loại tác động này có được chương trình nhận không?
3. Tài nguyên có đúng chủ thể và nằm trong scope, kể cả ngoại lệ bên thứ ba/path không?
4. Người tấn công có làm được từ quyền ban đầu phù hợp không? Admin thực hiện đúng quyền admin chưa phải nâng quyền.
5. Đã loại hành vi được thiết kế/đã công bố/known issue chưa?
6. Có dữ liệu/hành động cụ thể vượt quyền, thay vì chỉ status 200 hoặc lỗi chung không?
7. Có vượt danh sách trường hợp thường bị từ chối, hoặc chuỗi bổ sung đã chứng minh chưa?

Thiếu câu trả lời thì dừng viết kết luận và xác minh thêm hoặc loại hướng đó. Câu 6 chưa đủ có thể cần hạ mức tin cậy, không tự đoán một mức severity mới.

## Finding về quyền cần chứng minh danh tính

Với IDOR/BOLA/auth bypass/ATO/nâng quyền, ghi rõ phiên A/B, đối tượng thuộc ai, phiên mới có tái hiện được không và khác biệt giữa ẩn danh/đăng nhập. Không bỏ trống các trường nhận diện. A đọc dữ liệu chính A hoặc cùng một token bị nhầm thành hai phiên không chứng minh truy cập chéo.

## Các trường hợp chưa đủ

XSS chỉ thấy phản chiếu/popup nhưng chưa giải thích ngữ cảnh; SSRF chỉ DNS; IDOR trên dữ liệu mình; chuỗi lỗi SQL chưa có đối chứng; CORS wildcard chưa có PoC trình duyệt đọc dữ liệu; redirect đơn lẻ; OTP không lockout nhưng chưa vượt xác thực; SAML metadata không có lỗi xử lý assertion. Áp tiêu chí của chương trình, không coi nhãn scanner là kết luận.

## Dấu hiệu nên loại sớm

Chỉ chứng minh admin làm việc được phép; khẳng định lý thuyết không PoC; nhiều điều kiện chưa đạt; thiếu header/cookie flag/DMARC đơn thuần; self-XSS; introspection không vượt quyền; form không nhạy cảm thiếu rate limit; các dấu hiệu ở trên chưa có tác động độc lập.

## Trường hợp cần chuỗi

Redirect→OAuth code→ATO; SSRF DNS→request/dữ liệu nội bộ; CORS→đọc dữ liệu có phiên; prompt injection→chatbot IDOR. Chỉ báo phần chuỗi đã chạy từ đầu đến cuối. Nếu chưa làm được và finding đầu chưa đủ độc lập, giữ như manh mối.

## Đầu ra

**GO:** bảy câu đạt, chuyển validate rồi report. **KILL [lý do]:** nêu câu chưa đạt, như chưa có request, cần quyền admin vốn có hoặc redirect chưa có tác động. **DOWNGRADE:** nêu bằng chứng đang chỉ ở mức nào, ví dụ mới HTTP 200 và cần hai tài khoản để chứng minh dữ liệu người khác.
