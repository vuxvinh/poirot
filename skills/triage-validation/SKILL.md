---
name: triage-validation
description: "Sàng lọc và xác minh phát hiện trước khi viết báo cáo. Gồm bộ 7 câu hỏi, kiểm tra danh tính bổ sung, 4 bước trước khi gửi, các dấu hiệu nên loại bỏ, chuỗi tác động cần chứng minh và hướng dẫn CVSS. Mục tiêu là tránh dành thời gian cho báo cáo thiếu cơ sở hoặc bị đánh giá N/A."
---

<a id="triage--validation"></a>

# Sàng lọc và xác minh phát hiện

**N/A** là kết quả không công nhận báo cáo theo điều kiện chương trình. **Informational** là ghi nhận thông tin, chưa đủ tác động để coi là lỗ hổng được trả thưởng. Tài liệu ưu tiên loại bỏ sớm manh mối yếu; chỉ đầu tư viết báo cáo khi đã trả lời được các câu hỏi bằng bằng chứng.

<a id="the-7-question-gate"></a>

## Bộ kiểm tra 7 câu hỏi

Đi theo thứ tự. Nếu không đáp ứng điều kiện, dừng hướng báo cáo; riêng câu 6 có thể hạ mức độ thay vì loại bỏ ngay như quy tắc bên dưới. Tài liệu còn bổ sung câu 8 để kiểm tra danh tính trong phiên có đăng nhập.

<a id="q1-can-an-attacker-use-this-right-now-step-by-step"></a>

### Câu 1: Có thể tái hiện ngay bằng những bước cụ thể không?

Viết rõ năm điều: cần tài khoản hoặc ID nào; yêu cầu HTTP chính xác gồm phương thức, URL, header, thân; kết quả đọc/sửa/xóa được gì; hậu quả thực tế như chiếm tài khoản, đọc dữ liệu cá nhân hoặc mất tiền; và chi phí về thời gian, tiền hay tài khoản trả phí. Nếu không viết được yêu cầu HTTP có thể gửi thật, loại bỏ manh mối.

<a id="q2-is-the-impact-on-the-programs-accepted-impact-list"></a>

### Câu 2: Chương trình có chấp nhận loại tác động này không?

Đọc mục Vulnerability Types và Out of Scope trên trang chương trình. Những ví dụ phân mức trong tài liệu:

- Critical: chiếm tài khoản bất kỳ không cần tương tác, RCE, SQLi lấy dữ liệu hoặc vượt xác thực quản trị.
- High: lộ nhiều dữ liệu cá nhân, nâng quyền, SSRF nội bộ trả dữ liệu, stored XSS ảnh hưởng mọi người dùng.
- Medium: IDOR với dữ liệu không quan trọng của người dùng cụ thể hoặc XSS cần nhấp trên trang nhạy cảm.
- Low: lộ thông tin không nhạy cảm hoặc clickjacking có PoC.

Nếu tác động nằm trong danh sách bị loại của chương trình, không gửi theo hướng đó.

<a id="q3-is-the-root-cause-in-an-in-scope-asset"></a>

### Câu 3: Nguyên nhân nằm trên tài nguyên được phép kiểm thử không?

Đối chiếu tên miền với danh sách cho phép, kể cả các tên miền nội bộ như `*.internal.target.com`. Kiểm tra đó có phải môi trường production hay staging/dev được cho phép riêng. Dịch vụ bên thứ ba như Stripe, Salesforce hoặc Google Auth không tự thuộc phạm vi chỉ vì mục tiêu sử dụng nó. Ngoài phạm vi thì dừng.

<a id="q4-does-it-require-privileged-access-that-an-attacker-cant-realistically-get"></a>

### Câu 4: Điều kiện ban đầu có thực tế với người tấn công không?

“Quản trị viên làm được thao tác của quản trị viên” thường chỉ là quyền quản trị được thiết kế sẵn. Ngược lại, người thường làm được việc chỉ dành cho quản trị viên là hướng hợp lệ. Điều kiện cần tiếp cận vật lý, thiết bị MFA hoặc đã chiếm sẵn tài khoản nạn nhân thường làm giảm mạnh giá trị của phát hiện; bản gốc xem hai trường hợp đầu thường không hợp lệ và trường hợp cuối đáng nghi hoặc chỉ mức thấp.

<a id="q5-is-this-already-known-or-accepted-behavior"></a>

### Câu 5: Hành vi này đã được công bố hoặc chấp nhận chưa?

Tìm tên endpoint và nhóm lỗi trong báo cáo công khai HackerOne/Bugcrowd; tìm issue bảo mật bằng `is:issue label:security ENDPOINT_NAME`; đọc CHANGELOG và tài liệu API/thiết kế. Nếu đã được thừa nhận hoặc là chủ đích có tài liệu, loại bỏ hướng báo cáo này.

<a id="q6-can-you-prove-impact-beyond-technically-possible"></a>

### Câu 6: Có tác động vượt mức “về kỹ thuật có thể xảy ra” không?

XSS cần cho thấy lấy cookie/phiên thay vì chỉ `alert(1)` hay `alert(document.domain)`; SSRF cần dữ liệu trả về từ dịch vụ nội bộ thay vì chỉ DNS; SQLi cần dữ liệu bảng thay vì lỗi; IDOR cần dữ liệu người dùng khác thay vì chỉ 200.

Nếu mới chứng minh được khả năng kỹ thuật nhưng chưa tới tác động đó, **hạ mức độ** theo quy tắc của câu này, không tự động loại bỏ toàn bộ phát hiện.

<a id="q7-is-this-a-known-invalid-bug-class"></a>

### Câu 7: Có thuộc nhóm không được gửi riêng lẻ không?

Đối chiếu danh sách “không gửi độc lập” bên dưới. Nếu nằm trong danh sách và chưa có chuỗi tác động đã được chứng minh, dừng báo cáo.

<a id="q8-identity-check-—-which-session-found-this-and-does-it-survive"></a>

### Câu 8 bổ sung: Phát hiện thuộc danh tính nào và có tái hiện ở danh tính khác không?

Với mọi phát hiện trong phiên đăng nhập, ghi:

1. `POIROT_SESSION_ID` dạng hash 12 ký tự từ `audit.jsonl`.
2. Danh tính và vai trò: người dùng quyền thấp A, quyền cao B, khóa API…
3. Bỏ toàn bộ header xác thực thì yêu cầu còn thành công không?
4. Chuyển sang phiên B với phạm vi dữ liệu tương ứng thì kết quả thế nào?
5. Phiên đã đăng xuất hoặc hết hạn còn đọc được dữ liệu không?

IDOR/BOLA cần chứng minh A đọc dữ liệu của B; chỉ truy cập được khi không đăng nhập là hướng thiếu xác thực, không nên gọi nhầm là IDOR. Nâng quyền cần chứng minh phiên quyền thấp làm được việc của quyền cao. Vượt xác thực phải hoạt động khi không có phiên hợp lệ; nếu đăng xuất là hết tác dụng, có thể đang kiểm tra phân quyền thay vì vượt xác thực.

Kiểm tra cả hai chiều giữa tài khoản. Hành vi chỉ có ở một danh tính có thể là ranh giới quyền đúng thiết kế. Nhật ký có `session_id` giúp đối chiếu các lần gửi. Chưa trả lời được các câu hỏi này thì phát hiện xác thực/phân quyền vẫn chưa được chứng minh; câu trả lời bỏ trống không được coi là đạt.

<a id="4-pre-submission-gates"></a>

## Bốn bước trước khi gửi báo cáo

<a id="gate-0-reality-check-30-seconds"></a>

### Bước 0 — Có thật không? Khoảng 30 giây

Có yêu cầu HTTP thực tế, đã đọc phạm vi chương trình, tái hiện được từ phiên mới và có ảnh/phần thân phản hồi/video làm bằng chứng. Chỉ đọc mã chưa đủ cho bước này.

<a id="gate-1-impact-validation-2-minutes"></a>

### Bước 1 — Tác động là gì? Khoảng 2 phút

Trả lời người tấn công làm được gì mà trước đó không được phép. Kết quả phải hơn việc xem thông tin không nhạy cảm, trừ khi chương trình chấp nhận loại đó. Phải có đối tượng chịu ảnh hưởng và không phụ thuộc một hành động rất khó xảy ra của nạn nhân.

<a id="gate-2-deduplication-check-5-minutes"></a>

### Bước 2 — Có trùng không? Khoảng 5 phút

Tìm Hacktivity của chương trình theo tiêu đề/endpoint, issue GitHub, 5 báo cáo công khai gần nhất, changelog và tài liệu. Tìm thêm `TARGET_NAME ENDPOINT_NAME bug bounty`. Không bỏ qua vấn đề đã được ghi nhận.

<a id="gate-3-report-quality-10-minutes"></a>

### Bước 3 — Báo cáo đủ rõ chưa? Khoảng 10 phút

Tiêu đề nêu nhóm lỗi, endpoint, người thực hiện và tác động; các bước có yêu cầu HTTP chính xác; ảnh/video chứng minh tác động; mức độ phù hợp CVSS 3.1 và định nghĩa chương trình; cách sửa một hoặc hai câu. Tránh lời khẳng định chỉ mang tính giả thuyết.

<a id="never-submit-list"></a>

## Những trường hợp không gửi thành báo cáo độc lập

Danh sách sau là quy tắc của tài liệu, cần đọc cùng chính sách chương trình:

- Thiếu CSP/HSTS/header bảo mật; thiếu SPF/DKIM/DMARC.
- Chỉ bật GraphQL introspection; chỉ lộ banner/phiên bản mà chưa có khai thác CVE hoạt động.
- Clickjacking trên trang không nhạy cảm; tabnabbing; CSV injection chưa chứng minh thực thi mã.
- CORS wildcard chưa chứng minh lấy dữ liệu có xác thực.
- Logout CSRF; self-XSS; open redirect chưa nối tới chiếm tài khoản hoặc lấy mã OAuth.
- OAuth client_secret trong ứng dụng di động là hành vi đã biết/được kỳ vọng.
- SSRF chỉ có DNS; host-header injection chưa tác động email đặt lại mật khẩu.
- Thiếu giới hạn tần suất trên tìm kiếm, liên hệ hoặc đăng nhập có Cloudflare như ví dụ gốc.
- Phiên không mất hiệu lực sau đăng xuất; cho nhiều phiên đồng thời.
- IP nội bộ trong lỗi; mixed content; thuật toán SSL yếu.
- Chỉ thiếu HttpOnly/Secure; liên kết ngoài hỏng; autocomplete ở ô mật khẩu.
- Pre-account takeover, trừ các điều kiện rất cụ thể mà chương trình chấp nhận.

<a id="common-na-classes-—-kill-signals"></a>

## Những dấu hiệu báo nhầm thường gặp

| Phát hiện nghi ngờ | Điều kiện cần kiểm tra để dừng sớm |
|---|---|
| Reflected XSS | CSP/sandbox ngăn mã chạy hoặc không truy cập được phiên; Dalfox chỉ hiện alert và chưa có tác động. |
| SSRF chỉ DNS | Interactsh/Collaborator không ghi nhận phản hồi HTTP chứa dữ liệu nội bộ. |
| IDOR với dữ liệu của mình | ID trong phản hồi vẫn thuộc tài khoản kiểm thử gửi yêu cầu. |
| SQLi chỉ báo lỗi | Không có dòng dữ liệu thật; có thể chỉ là lỗi hiển thị hoặc WAF. |
| CORS wildcard | Thiếu Access-Control-Allow-Credentials hoặc yêu cầu có xác thực bị 403. |
| Thiếu rate limit không nhạy cảm | Chỉ là tìm kiếm/liên hệ hoặc có lớp Cloudflare; chương trình chỉ chấp nhận auth/thanh toán/OTP. |
| Mẫu nuclei mức info | Chỉ nhận diện phiên bản, chưa chạy PoC vào dịch vụ thật. |
| MFA không khóa | 15 phản hồi 200 nhưng chưa có OTP nào được chấp nhận. |
| Chỉ open redirect | Không có redirect_uri OAuth và không có mã/token trong URL chuyển hướng. |
| “Vượt quyền” nhưng cần là admin sẵn | Người tấn công chưa có đường đạt điều kiện ban đầu đó. |
| Chỉ `alert(document.domain)` | Chưa chứng minh mất phiên hoặc dữ liệu theo tiêu chí bản gốc. |
| Lộ metadata SAML | Không lấy được khóa riêng/chứng chỉ ký nhạy cảm và metadata vốn được IdP công bố. |

Nếu trùng dấu hiệu loại bỏ, bản gốc yêu cầu gắn `[INFORMATIONAL]`, không tiếp tục `/validate` theo hướng đó và chuyển sang việc khác.

<a id="conditionally-valid-—-chain-required"></a>

## Những phát hiện cần một chuỗi tác động

| Điểm bắt đầu | Bằng chứng phải nối thêm | Mức theo ví dụ gốc |
|---|---|---|
| Open redirect | redirect_uri OAuth → lấy authorization code → chiếm tài khoản. | Critical. |
| Clickjacking | Thao tác nhạy cảm và PoC hoạt động. | Medium. |
| CORS wildcard | Yêu cầu có xác thực lấy dữ liệu cá nhân. | High. |
| CSRF | Chuyển tiền, đổi email hoặc xóa tài khoản. | High. |
| Vượt rate limit | Thử OTP/token đặt lại và thực sự thành công. | Medium/High. |
| SSRF chỉ DNS | Truy cập dịch vụ nội bộ và trả dữ liệu. | Medium. |
| Host-header injection | Email đặt lại mật khẩu dùng hostname đã chèn. | High. |
| Chèn chỉ dẫn AI | Đọc dữ liệu người khác qua IDOR. | High. |
| Liệt kê S3 bucket | Gói JS chứa khóa API hoặc bí mật OAuth. | Medium/High. |
| Self-XSS | CSRF kích hoạt trên nạn nhân mà họ không biết. | Medium. |
| Chiếm tên miền con | Có redirect_uri OAuth đăng ký tại đó. | Critical. |
| Introspection GraphQL | Mutation vượt xác thực hoặc IDOR ở node(). | High. |

<a id="cvss-31-quick-reference"></a>

## Tra cứu nhanh CVSS 3.1

<a id="common-score-examples"></a>

### Các ví dụ điểm trong bản gốc

| Tình huống | Điểm | Mức độ | Vector |
| --- | --- | --- | --- |
| IDOR đọc dữ liệu cá nhân, cần đăng nhập | 6.5 | Trung bình | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N |
| IDOR ghi/xóa dữ liệu người khác | 7.5 | Cao | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N |
| Vượt xác thực vào trang quản trị | 9.8 | Nghiêm trọng | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |
| Stored XSS lấy cookie | 8.8 | Cao | AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N |
| SQLi đọc toàn bộ cơ sở dữ liệu | 8.6 | Cao | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N |
| SSRF đến metadata đám mây | 9.1 | Nghiêm trọng | AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N |
| Tranh chấp dẫn đến chi tiêu hai lần | 7.5 | Cao | AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N |
| Vượt xác thực GraphQL | 8.7 | Cao | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N |
| JWT dùng thuật toán none | 9.1 | Nghiêm trọng | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |

<a id="metric-quick-guide"></a>

### Chọn các thành phần của vector

AV:N là qua Internet; AC:L là không cần điều kiện thời gian đặc biệt. PR:N không cần đăng nhập, PR:L cần tài khoản thường, PR:H cần quản trị. UI:N không cần nạn nhân hành động; UI:R cần tương tác như nhấp. C:H đọc được toàn bộ dữ liệu, C:L đọc hạn chế; I:H sửa được dữ liệu; A:H làm gián đoạn dịch vụ. S:U chỉ trong ứng dụng; S:C ảnh hưởng thành phần khác như trình duyệt/hệ điều hành/đám mây theo ví dụ của tài liệu.

<a id="kill-fast-rules"></a>

## Quy tắc loại bỏ nhanh

Không điền được mẫu câu 1 sau 5 phút thì chuyển hướng. Cần hơn hai điều kiện tiên quyết đồng thời, không có kết quả hữu hình, chỉ chứng minh quyền admin sẵn có, hành vi đã được mô tả là chủ đích hoặc mất hơn 30 phút ở câu 6 mà chưa có PoC tái hiện được: đều là tín hiệu dừng theo bản gốc.

<a id="anti-patterns-that-lose-money"></a>

## Những cách làm gây lãng phí công sức

Viết trước khi xác nhận; gửi tác động giả thuyết; coi API trả nhiều trường là lỗi mà không xem độ nhạy cảm; gộp hai lỗi độc lập; dùng báo cáo A thay bằng chứng cho B; nâng mức độ quá tay; hoặc mô tả tác động quá ít khiến người nhận không hiểu vì sao lỗi quan trọng. Mỗi lỗi phải có bước xác nhận riêng từ đầu.
