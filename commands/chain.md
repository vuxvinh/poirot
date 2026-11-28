---
description: "Từ lỗi A đã xác nhận, tìm B/C liên quan và kiểm chứng khả năng nối thành chuỗi có tác động lớn hơn. Ví dụ IDOR→ATO, SSRF→metadata cloud, redirect→OAuth. Cú pháp: /chain."
---

# /chain

Dùng khi đã có một finding thật nhưng tác động còn thấp hoặc chỉ hợp lệ nếu nối với bước khác. Lệnh giúp đặt giả thuyết B/C từ nguyên nhân của A; không tự coi các mắt xích chưa thử là lỗi đã xác nhận.

## Cách dùng

```
/chain
```

Cung cấp nhóm lỗi A, endpoint, hành động đã làm được và nền tảng/chương trình mục tiêu.

## Từ A chọn B/C để kiểm tra

| A | B nên đối chiếu | C liên quan |
|---|---|---|
| IDOR GET /api/user/X/orders | PUT/DELETE cùng path | Endpoint cùng controller |
| IDOR v2 | Cách xử lý ở v1 | API mobile |
| Vượt quyền một endpoint | Mọi endpoint cùng nhóm | API cũ |
| Stored XSS | Admin có xem theo luồng bình thường không | Email/export/PDF render cùng dữ liệu |
| SSRF có DNS callback | Request tới dịch vụ nội bộ được phép thử | Redirect dẫn request tới đích khác |
| SQLi một tham số | Các tham số còn lại cùng endpoint | Trường cùng loại ở endpoint liên quan |
| Upload PNG | SVG/HTML hoặc loại được handler xử lý khác | Hai phần mở rộng shell.php.jpg |
| OAuth thiếu PKCE | State có chống CSRF không | Code có đổi token hai lần được không |
| Open redirect | OAuth redirect_uri có đi qua đó | Tác động phishing nếu chương trình nhận |
| GraphQL introspection | Quyền mutation | IDOR qua node(id) |
| Race coupon | Credit/ví | Bộ đếm rate limit |
| Liệt kê S3 | Bundle JS chứa secret | Tệp .env trong bucket |
| OTP không giới hạn | Khả năng dò thật | Token reset mật khẩu |
| CSRF hành động nhạy cảm | XSS lấy token/khởi phát hành động | Form tự gửi hoặc img nếu sink cho phép |
| Traversal | Tệp log/environ có đọc/include được | Log poisoning tới thực thi mã |
| Key trong JS | Quyền API thật của key | Key khác cùng bundle |
| Prompt injection | Chatbot đọc dữ liệu tài khoản khác | Dữ liệu đi ra qua ảnh/link/tool |

## Sáu chuỗi minh họa

1. **S3→bundle→secret→OAuth:** liệt kê bucket, lấy JS, tìm OAuth credential rồi kiểm tra luồng đổi code/PKCE. Nguồn gọi mẫu Coinbase và kể ba báo cáo Low/Medium/Medium; cách tách báo cáo phải theo nguyên nhân/chính sách thực tế.
2. **Redirect→code OAuth→ATO:** xác nhận `/redirect?to=https://evil.com`, xem OAuth có chấp nhận đích gián tiếp đó, code có tới nơi đánh dấu và có đổi được thành token không. Vẫn cần ghi rõ tương tác của nạn nhân và các điều kiện còn lại.
3. **Stored XSS→hành động admin:** admin xem nội dung theo luồng ứng dụng, script có thể gửi thao tác bằng quyền admin. Chứng minh hành động được phép thử, không tự gán quyền chỉ vì popup xuất hiện.
4. **SSRF DNS→dịch vụ/metadata:** từ callback chuyển sang chứng minh dữ liệu trả về; nếu có IAM credential thì đối chiếu quyền bằng phép xác minh tối thiểu nằm trong scope. Metadata không mặc nhiên cấp toàn quyền cloud.
5. **Takeover→OAuth redirect_uri:** tài nguyên DNS bỏ trống có thể nhận lại và đồng thời là redirect_uri đã đăng ký; cần xác minh cả quyền kiểm soát lẫn code/token hoạt động.
6. **Prompt injection→IDOR→exfil:** chatbot của A nhận yêu cầu về ticket của user B, trả dữ liệu B ngoài quyền và renderer/tool đưa dữ liệu đó ra URL đánh dấu. Mỗi bước cần bằng chứng từ hai tài khoản thử.

## Điều kiện trước khi theo B

A phải có request/response thật. B phải tạo hành vi khác cần chứng minh — khác cơ chế, endpoint hoặc tác động có ý nghĩa — và tự vượt câu hỏi “người tấn công làm được gì ngay trong điều kiện này?”. Chỉ gộp A+B khi chúng thực sự là một chuỗi; lỗi độc lập có thể báo riêng theo quy định. Không bảo đảm mỗi bước sẽ được trả một khoản thưởng.

## Giới hạn thời gian

Nguồn gợi ý: sau 20 phút chưa xác nhận B, quay lại báo A nếu A đã đủ điều kiện độc lập; nếu không, ghi manh mối rồi chuyển hướng. A+B+C đã đủ thì viết báo cáo thay vì tìm D. Nếu B cần điều kiện không thể kiểm tra, nêu giới hạn thay vì khẳng định. Ba ứng viên B liên tiếp không qua kiểm tra thực tế thì dừng tìm cụm.

Dấu hiệu sa đà: hơn 30 phút chưa có PoC, đã tới ứng viên “có lẽ” thứ tư, cần nhiều điều kiện chưa chứng minh, hoặc liên tục nói “có thể dẫn tới…” nhưng chưa có request cụ thể.
