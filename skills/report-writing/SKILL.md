---
name: report-writing
description: "Viết báo cáo sau khi đã xác minh lỗi: nêu tác động ngay đầu, đưa yêu cầu/phản hồi tái hiện được, chấm mức độ theo bằng chứng và chuẩn bị bản gửi cho HackerOne, Bugcrowd, Intigriti hoặc Immunefi. Có mẫu nội dung, cách lưu hồ sơ, CVSS 3.1/4.0, checklist trước gửi và cách giải thích khi mức độ bị hạ."
---

# Viết báo cáo lỗ hổng dễ kiểm tra

Người tiếp nhận cần biết ngay: lỗi ở đâu, ai khai thác được, thực hiện bằng cách nào và hậu quả gì đã được chứng minh. Viết như đang giải thích cho một người, dùng câu chủ động và tránh suy đoán.

## Quy tắc quan trọng nhất

Tránh “could potentially”, “could be used to”, “may allow”. Nếu chưa chứng minh được thì chưa khẳng định kết quả. Ví dụ:

- Chưa tốt: “Lỗ hổng có thể có khả năng cho phép truy cập dữ liệu người dùng”.
- Rõ ràng: “Đổi user_id sang ID của người khác cho phép đọc lịch sử đơn hàng. Tôi kiểm tra bằng attacker@test.com (ID 123) và victim@test.com (ID 456); tài khoản thứ nhất nhận được đơn hàng của tài khoản thứ hai, gồm địa chỉ giao hàng và bốn số cuối phương thức thanh toán”.

## Lưu đủ hồ sơ trên đĩa

Mỗi phát hiện cần một thư mục `findings/<target-or-program>-<bug-class>/` chứa bản nháp, checklist, tham khảo, căn cứ phản hồi việc hạ mức và ghi chú gửi cuối. Không dựa vào lịch sử cuộn terminal/tmux.

Tối thiểu có `hackerone-report.md` hoặc tệp tương ứng Bugcrowd/Intigriti/Immunefi, `submission-notes.md` và `evidence/` chứa ảnh, đầu ra curl hoặc phản hồi khi có. Nếu `poirot/tools/validate.py` đã tạo submission-notes.md, cập nhật nó thay vì tạo bản trùng.

## Đặt tiêu đề theo tác động

> [Nhóm lỗi] tại [endpoint/tính năng cụ thể] cho phép [vai trò người tấn công] thực hiện [tác động] đối với [phạm vi nạn nhân].

Ví dụ tốt: IDOR tại `/api/v2/invoices/{id}` cho phép người đã đăng nhập đọc hóa đơn khách hàng khác; thiếu xác thực tại `POST /api/admin/users` cho phép tạo admin; stored XSS trong giới thiệu hồ sơ chạy ở trang quản trị; SSRF qua URL nhập ảnh đến metadata AWS EC2; hoặc tranh chấp khi dùng coupon khiến mã dùng một lần được dùng nhiều lần.

Tránh “Phát hiện IDOR”, “Kiểm soát truy cập bị hỏng”, “XSS trong dữ liệu nhập”, “Lỗi bảo mật API”, “Truy cập trái phép dữ liệu”: chúng chưa nêu vị trí và hậu quả.

## Mẫu HackerOne

**Summary — Tóm tắt:** một đoạn nêu lỗi, endpoint, phương thức, tham số, dữ liệu và quyền cần có. Ví dụ endpoint `/api/users/{user_id}/orders` không kiểm tra người gửi có sở hữu user_id, khiến tài khoản miễn phí đọc được email, địa chỉ, số điện thoại và lịch sử mua của người khác.

**Vulnerability Details — Chi tiết:** nhóm IDOR/BOLA; ví dụ CVSS 3.1 6.5 Medium, `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`; endpoint `GET /api/users/{user_id}/orders`.

**Steps to Reproduce — Tái hiện:** khai báo tài khoản attacker@test.com ID 123, victim@test.com ID 456, mục tiêu https://target.com. Đăng nhập A lấy bearer token rồi gửi:

```http
GET /api/users/456/orders HTTP/1.1
Host: target.com
Authorization: Bearer ATTACKER_TOKEN_HERE
```

Phản hồi minh họa chứa orders, ID đơn 789, email victim@test.com và địa chỉ 123 Main St. Phải kèm đoạn JSON/ảnh thực tế thể hiện dữ liệu B được trả cho phiên A; không trình bày các giá trị mẫu như kết quả thật.

**Impact — Tác động:** mô tả khả năng liệt kê user_id, dữ liệu nào bị lộ như họ tên/email/địa chỉ/lịch sử mua/bốn số cuối thanh toán, số tài khoản ảnh hưởng và công sức khai thác. Bản gốc minh họa khoảng 100.000 người dùng, chỉ cần tài khoản miễn phí và vòng lặp vài phút; chỉ dùng số liệu này khi có căn cứ tương ứng.

**Recommended Fix — Cách sửa:** kiểm tra ownership ở máy chủ, như `if order.user_id != current_user.id: raise Forbidden()`.

**Supporting Materials — Tệp kèm:** ảnh phiên A nhận dữ liệu B và video tái hiện nếu có.

## Mẫu Bugcrowd

Tiêu đề mẫu: “[IDOR] Đọc lịch sử đơn hàng không có quyền qua /api/users/{id}/orders”. Đặt `VRT Category: Broken Access Control > IDOR > P2` theo ví dụ.

Các phần cần có: mô tả ưu tiên tác động; các bước với yêu cầu/phản hồi chính xác; PoC ảnh/video; kết quả mong đợi so với thực tế; căn cứ mức độ; cách sửa.

Với ví dụ IDOR, mong đợi là `403 Forbidden` khi user_id không thuộc người đăng nhập, thực tế là `200 OK` kèm toàn bộ đơn của B. Lý do P2/High trong mẫu là đọc dữ liệu cá nhân người khác, ảnh hưởng mọi tài khoản, không cần nạn nhân tương tác, có thể tự động hóa lấy [N] bản ghi. Sửa bằng kiểm tra quyền sở hữu, như `if order.user_id != current_user.id: raise 403`.

## Mẫu Intigriti

Tiêu đề: “[Nhóm lỗi]: [Tác động trong một dòng] tại [endpoint/tính năng]”. Mở đầu bằng tác động, nêu endpoint, phương thức, tham số, dữ liệu và quyền cần có.

Phần tái hiện ghi attacker@test.com là tài khoản thường, victim@test.com và ngày thử. Mẫu yêu cầu gồm `METHOD /endpoint HTTP/1.1`, `Host: target.com`, `Authorization: Bearer ATTACKER_TOKEN`, `Content-Type: application/json` và thân `{"param": "victim_id_here"}`. Kèm phản hồi thực tế chứa email/địa chỉ của B.

Phần tác động định lượng dữ liệu, người dùng và thao tác thực hiện được. Ghi điểm, mức độ và vector CVSS 3.1 đầy đủ. Cách sửa một đến ba câu, có mã khi hữu ích. Đính ảnh hoặc video Loom cho chuỗi phức tạp.

Ghi chú của bản gốc: người gửi chọn Critical/High/Medium/Low/Exceptional; dùng CVSS 3.1, một số chương trình mới chấp nhận 4.0; video PoC được đánh giá cao; và vẫn phải tuân theo điều khoản safe harbor của chương trình khi quyết định mức kiểm thử.

## Mẫu Immunefi

Tiêu đề: “[Nhóm lỗi] — [Tên giao thức] — [Mức độ]”. Tóm tắt nguyên nhân, hàm lỗi, tác động kinh tế và chi phí; dùng số cụ thể nếu chứng minh được, như rút X USD trong Y giao dịch.

Chi tiết mẫu nêu `VulnerableContract.sol`, `claimRedemption()`, lỗi đồng bộ trạng thái kế toán và mức Critical. Chỉ ra đoạn mã nguyên nhân kèm chú thích. PoC phải là phép thử Foundry hoạt động, chạy được bằng `forge test --match-test test_exploit -vvvv`; khung mẫu dùng `pragma solidity ^0.8.0;` và `contract ExploitTest is Test`.

Tác động cần nêu X% TVL bằng Y USD, chi phí gas Z và khả năng lặp lại khi có bằng chứng. Khắc phục bằng thay đổi mã cụ thể trước/sau.

## Tra cứu CVSS 3.1

Điểm phụ thuộc `AV, AC, PR, UI, S, C, I, A`. Các giá trị/trọng số được bản gốc liệt kê: AV Network 0.85/Local 0.55; AC Low 0.77/High 0.44; PR None 0.85/Low 0.62/High 0.27; UI None 0.85/Required 0.62; C High 0.56/Low 0.22; I High 0.56; A High 0.56. Scope thay đổi hoặc không thay đổi ảnh hưởng cách tính, không phải cộng các số này một cách trực tiếp.

Các ví dụ: IDOR đọc dữ liệu cá nhân 6.5 Medium; IDOR ghi/xóa 7.5 High; vượt xác thực quản trị 9.8 Critical; stored XSS 5.4–8.8 Medium–High; SQLi lấy dữ liệu 8.6 High; SSRF metadata 9.1 Critical; double spend 7.5 High; vượt xác thực GraphQL 8.7 High; JWT none 9.1 Critical. Đây là ví dụ trong nguồn, không thay việc chấm theo điều kiện thực tế.

## Hướng dẫn chọn mức độ

- **Critical/P1:** chiếm tài khoản bất kỳ không cần tương tác; RCE; SQLi đọc/sửa toàn DB; vào quản trị không xác thực; SSRF metadata lấy IAM credential.
- **High/P2:** lộ hàng loạt dữ liệu cá nhân/SSN/thanh toán; user lên admin; SSRF đọc dịch vụ nội bộ; stored XSS ở tính năng nhạy cảm ảnh hưởng mọi người; vượt thanh toán gây mất tiền không giới hạn.
- **Medium/P3:** IDOR dữ liệu không quan trọng của người cụ thể; XSS trang ít nhạy cảm cần tương tác; CSRF thao tác quan trọng nhưng chưa nghiêm trọng; vượt rate limit OTP có chứng minh công sức/thành công.
- **Low/P4:** lộ thông tin không nhạy cảm, không có dữ liệu cá nhân; clickjacking thao tác nhạy cảm có PoC; CORS chỉ đọc dữ liệu hạn chế.

## Tự đánh giá tác động trước khi chọn mức

Bản gốc dùng các câu hỏi định hướng: có dữ liệu cá nhân/y tế/tài chính người khác (+1), có chiếm tài khoản hoặc nâng quyền (+2), không cần nạn nhân tương tác (+1), ảnh hưởng toàn bộ người dùng (+1), và khai thác từ ngoài mạng là cơ sở cân nhắc High+. Đây là cách gợi ý đánh giá, không phải công thức tính CVSS.

## Giải thích khi mức độ bị hạ

| Nhận xét từ chương trình | Dữ kiện nên đưa ra |
|---|---|
| “Cần đăng nhập” | Chỉ cần tài khoản miễn phí, không có vai trò đặc biệt. |
| “Tác động hạn chế” | Số người, loại dữ liệu và số tiền thực sự bị ảnh hưởng. |
| “Đã biết” | Đề nghị mã báo cáo liên quan; nêu đã tìm trong Hacktivity. |
| “Đúng thiết kế” | Đề nghị tài liệu mô tả hành vi chủ đích. |
| “CVSS thấp” | Giải thích tác động nghiệp vụ và lượng dữ liệu lấy được trong thời gian đã đo. |
| “Không khai thác được” | Yêu cầu/phản hồi chính xác thể hiện dữ liệu B trả cho phiên A. |

## Checklist 60 giây trước khi gửi

Tiêu đề rõ; câu đầu nêu tác động; có yêu cầu HTTP; có phản hồi/ảnh; dùng hai tài khoản; có điểm/vector; sửa lỗi một hoặc hai câu; không sai đường dẫn/tham số; dưới 600 từ; mức độ khớp tác động; không dùng lời suy đoán; và tái hiện được từ trạng thái mới.

## Tra cứu CVSS 4.0 cho chương trình sử dụng phiên bản mới

Bản gốc ghi CVSS 4.0 ra mắt tháng 11-2023. Các khác biệt được nêu: thêm AT (điều kiện cần để tấn công), UI chia None/Passive/Active, bỏ Scope, tách tác động lên hệ thống có lỗi với hệ thống tiếp theo. AV, AC và PR giữ các nhóm giá trị tương ứng.

| Ví dụ gốc | Điểm | Vector |
|---|---|---|
| RCE không cần đăng nhập | 10.0 | CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H |
| IDOR đọc dữ liệu cá nhân, cần đăng nhập | 6.9 | CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N |
| Stored XSS được admin xem | 8.2 | CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N |
| SSRF metadata đám mây | 8.7 | CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:H/SI:H/SA:N |

Dùng https://www.first.org/cvss/calculator/4.0 để tính. VC/VI/VA là bí mật/toàn vẹn/sẵn sàng của hệ thống có lỗi; SC/SI/SA là ảnh hưởng hệ thống tiếp theo. AT:N không cần điều kiện đặc biệt, AT:P có điều kiện như tranh chấp/cấu hình; UI:N không tương tác, UI:P tương tác thụ động, UI:A hành động chủ động. Đưa cả vector bắt đầu `CVSS:4.0/AV:...` để người nhận kiểm tra căn cứ chấm điểm.

## Giọng văn tự nhiên

Dùng “Tôi” thay “nhà nghiên cứu”; đi thẳng đến tác động ở câu đầu; đoạn ngắn; đánh số bước; dẫn tài liệu liên quan. Khi trao đổi mức độ, có thể nêu tài khoản miễn phí, loại dữ liệu thuộc GDPR, N bản ghi trong vài phút, khai thác từ bên ngoài hoặc hậu quả tương đương lộ toàn bộ tính năng — nhưng chỉ khi có bằng chứng.

Tránh thuật ngữ người nhận có thể không biết, giải thích IDOR dài năm đoạn, chuỗi chưa thực hiện, câu bị động và “dường như/có vẻ”.

## Trình bày bước tái hiện

Khai báo A attacker@test.com ID 111 và B victim@test.com ID 222, đều đăng ký bình thường. Đăng nhập A, thay ID của A bằng B trong yêu cầu:

```http
GET /api/v2/resource/222 HTTP/1.1
Host: target.com
Authorization: Bearer ACCOUNT_A_TOKEN
```

Phản hồi mẫu là `{"id": 222, "email": "victim@test.com", "name": "Victim User", "address": "..."}`. Kèm phản hồi thực tế của phép thử. Mong đợi `403 Forbidden`; thực tế `200 OK` chứa dữ liệu riêng của B. Như vậy người tiếp nhận thấy rõ cả danh tính gửi, đối tượng được yêu cầu và quyền truy cập bị vi phạm.
