# Quy tắc viết báo cáo lỗ hổng

Báo cáo rõ ràng giúp người tiếp nhận dễ xác minh lỗi và hiểu tác động. Theo quan điểm của tài liệu gốc, chất lượng báo cáo ảnh hưởng trực tiếp đến khả năng nhận thưởng.

## 1. Viết điều đã chứng minh, tránh suy đoán

Tránh những câu chỉ nói đến khả năng chưa được kiểm chứng, như “có thể có khả năng cho phép”, “có lẽ thực hiện được” hoặc “có thể kết hợp với X để gây ra Y”. Hãy viết rõ hành động, cách thực hiện và kết quả thực tế:

> Kẻ tấn công có thể [hành động cụ thể] bằng cách [phương pháp cụ thể].

Nếu chưa viết được câu này dựa trên bằng chứng, phát hiện vẫn cần kiểm tra thêm.

## 2. Kiểm tra đủ 7 câu hỏi trước khi viết

Mọi phát hiện phải vượt qua toàn bộ bộ kiểm tra 7 câu hỏi. Nếu một câu trả lời không đạt, dừng hướng báo cáo đó. Tài liệu ưu tiên tránh báo cáo thiếu cơ sở, vì kết quả N/A làm giảm tỷ lệ báo cáo hợp lệ.

## 3. Luôn kèm bằng chứng tái hiện lỗi

**PoC** là phép thử hoặc ví dụ chứng minh lỗi thực sự xảy ra. Kết quả phải thể hiện tác động:

- **IDOR:** phản hồi chứa dữ liệu của tài khoản nạn nhân trong phép thử, không chỉ có mã `200 OK`.
- **XSS:** chứng minh tác động, chẳng hạn việc lấy được cookie trong phép thử; chỉ hiện `alert(document.domain)` chưa đáp ứng mức bằng chứng mà tài liệu yêu cầu.
- **SSRF:** cho thấy phản hồi từ dịch vụ nội bộ, không chỉ có tín hiệu DNS.
- **SQLi:** cho thấy nội dung cơ sở dữ liệu, không chỉ một thông báo lỗi.

Một phát hiện mới dừng ở “về kỹ thuật có thể xảy ra” mà chưa có PoC thì, theo tiêu chí của tài liệu, chỉ đủ ghi nhận ở mức thông tin.

## 4. Điểm CVSS phải phản ánh tác động thực tế

Không nâng mức Trung bình thành Nghiêm trọng để làm báo cáo có vẻ nặng hơn. Cũng không đánh giá thấp một lỗi thực sự nghiêm trọng. Dùng công thức CVSS 3.1 và căn cứ vào điều kiện khai thác cùng tác động đã chứng minh.

Các ví dụ chấm điểm trong bản gốc:

| Tình huống | Điểm và mức độ |
|---|---|
| IDOR đọc dữ liệu cá nhân, cần đăng nhập | 6.5 — Trung bình |
| Vượt xác thực để có quyền quản trị | 9.8 — Nghiêm trọng |
| SSRF truy cập metadata đám mây | 9.1 — Nghiêm trọng |

## 5. Không gửi riêng những phát hiện trong danh sách bị loại

Theo bộ tiêu chí của tài liệu, các trường hợp sau không đủ để gửi thành báo cáo độc lập:

- Thiếu các header như CSP, HSTS hoặc X-Frame-Options.
- Chỉ bật tính năng xem cấu trúc GraphQL, gọi là introspection.
- Self-XSS: người dùng chỉ khiến mã chạy trong ngữ cảnh của chính mình.
- Chỉ có open redirect, tức chuyển hướng đến địa chỉ tùy ý.
- SSRF chỉ tạo tín hiệu DNS.
- CSRF chỉ khiến người dùng đăng xuất.
- Chỉ thiếu các thuộc tính bảo vệ cookie.
- Thiếu giới hạn tần suất ở biểu mẫu không quan trọng.
- Lộ phiên bản phần mềm hoặc banner nhưng chưa có cách khai thác hoạt động.

Nếu muốn chứng minh tác động lớn hơn, phải xây dựng và kiểm tra được chuỗi khai thác trước khi báo cáo.

## 6. Kiểm tra xem dữ liệu có vốn đã công khai không

Trước khi báo lỗi lộ thông tin:

1. Mở mục tiêu trong cửa sổ ẩn danh và không đăng nhập.
2. Kiểm tra xem có đọc được đúng dữ liệu đó không.
3. Nếu dữ liệu vốn đã công khai, việc đọc được nó sau khi đăng nhập chưa chứng minh lỗi lộ thông tin.

## 7. Dùng hai tài khoản khi kiểm tra IDOR

- **Tài khoản A:** tài khoản gửi yêu cầu trong vai người tấn công.
- **Tài khoản B:** tài khoản sở hữu dữ liệu cần được bảo vệ.

Báo cáo cần thể hiện rõ: “Tôi gửi yêu cầu bằng token của A nhưng dùng ID của B, và nhận được dữ liệu riêng tư của B.” Chỉ thử với dữ liệu của chính A chưa chứng minh được truy cập trái phép.

## 8. Trình bày theo yêu cầu của nền tảng

| Nền tảng | Thứ tự nội dung được tài liệu đề xuất |
|---|---|
| HackerOne | Tóm tắt nêu tác động → CVSS → Các bước tái hiện → Tác động → Cách sửa. |
| Bugcrowd | Nhóm VRT trong tiêu đề → Mô tả → Kết quả mong đợi và thực tế → Căn cứ đánh giá mức độ. |
| Intigriti | Nêu rõ CVSS → Các bước thực hiện dễ theo dõi → Tác động đến hoạt động kinh doanh. |
| Immunefi | Nguyên nhân trong mã nguồn → PoC bằng Foundry → Thiệt hại tài chính được định lượng. |

## 9. Cố gắng giữ báo cáo dưới 600 từ

Người tiếp nhận thường đọc nhanh để tìm thông tin chính. Tài liệu đề xuất bố cục:

- Câu đầu: kẻ tấn công làm được gì.
- Hai câu tiếp theo: thực hiện qua endpoint, tham số và phương thức nào.
- Các bước tái hiện: đánh số rõ ràng, kèm yêu cầu HTTP chính xác.
- Tác động: một đoạn, có số liệu khi chứng minh được.
- Cách sửa: một hoặc hai câu.

## 10. Cách giải thích khi mức thưởng hoặc mức độ bị hạ

Chỉ dùng các lập luận sau khi có bằng chứng phù hợp:

> “Lỗi này chỉ yêu cầu tài khoản miễn phí, không cần đặc quyền.”
>
> “Dữ liệu bị lộ gồm [loại dữ liệu cá nhân], thuộc phạm vi các yêu cầu GDPR/CCPA.”
>
> “Kẻ tấn công có thể tự động hóa để lấy toàn bộ [N] bản ghi trong vài phút.”
>
> “Có thể khai thác từ bên ngoài, không cần quyền truy cập mạng nội bộ.”
>
> “Tác động tương đương việc toàn bộ [tính năng/loại dữ liệu] bị xâm phạm.”

## 11. Tách các lỗi độc lập thành báo cáo riêng

Nếu A và B là hai lỗi độc lập, nằm ở các endpoint khác nhau và có tác động riêng, hãy gửi hai báo cáo. Chỉ gộp khi cả hai là mắt xích cần thiết của cùng một chuỗi tấn công.

## 12. Đặt tiêu đề theo công thức rõ ràng

> [Nhóm lỗi] tại [endpoint/tính năng cụ thể] cho phép [vai trò người tấn công] thực hiện [tác động] đối với [phạm vi bị ảnh hưởng].

Ví dụ:

- IDOR tại `/api/v2/invoices/{id}` cho phép người dùng đã đăng nhập đọc hóa đơn của khách hàng khác.
- Thiếu xác thực tại `POST /api/admin/users` cho phép người chưa đăng nhập tạo tài khoản quản trị.
- Stored XSS trong phần giới thiệu hồ sơ chạy trong trang quản trị và có thể dẫn đến nâng quyền.

Tránh các tiêu đề chung chung như “Phát hiện IDOR”, “Vấn đề bảo mật trong API” hoặc “XSS ở dữ liệu nhập vào”. Chúng không cho biết lỗi nằm ở đâu và gây ra hậu quả gì.
