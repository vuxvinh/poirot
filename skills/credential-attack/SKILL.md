---
name: credential-attack
description: "Hướng dẫn đánh giá và tổ chức phép thử thông tin xác thực khi chương trình cho phép rõ ràng. Gồm tạo danh sách mật khẩu theo mục tiêu, xếp hạng bằng HIBP, thu thập tên đăng nhập công khai và thử theo vòng có giới hạn. Giải thích chế độ, nguy cơ khóa tài khoản, cách tránh báo nhầm và thời điểm phải dừng."
---

# Quy trình kiểm thử thông tin xác thực

Tài liệu mô tả **password spray**: thử một mật khẩu trên danh sách tài khoản trong mỗi vòng, thay vì thử liên tiếp nhiều mật khẩu vào một tài khoản. Đây là nhánh riêng sau `/recon`, song song với việc tìm lỗi web qua `/hunt`, không thay thế nó.

Bản gốc dẫn Verizon DBIR về vai trò thông tin xác thực bị đánh cắp và cho rằng từ vựng riêng của công ty — tên sản phẩm, thành phố, mã dự án — hữu ích hơn chỉ dùng rockyou.txt. Các mẫu được nêu là `{CompanyName}{Year}!`, `{ProductName}{Season}`, `{City}123`; tác giả dẫn tỷ lệ 0,01% đến hơn 1% như kinh nghiệm, không phải kết quả bảo đảm.

## Khi nào nên hoặc không nên chạy?

Chỉ cân nhắc khi tìm thấy trang đăng nhập web/O365/Okta/OAuth, chính sách **cho phép rõ ràng** kiểm thử xác thực hoặc thông tin đăng nhập và chấp nhận thời lượng từ 30 phút đến nhiều giờ.

Bỏ qua nếu chính sách cấm credential stuffing/brute force/password attack; chỉ có SSO thuộc nhà cung cấp ngoài quyền kiểm soát; hoặc giới hạn nghiêm đến mức một lần thử mỗi 30 phút cũng gây cảnh báo. Không bắt đầu nếu không có điểm đăng nhập, mọi điểm có WAF/Bot Management mạnh, mục tiêu có cơ chế giám sát chủ động như bản gốc nêu, hoặc chưa có danh sách từ đã làm sạch.

## Bốn giai đoạn

`/wordlist-gen` → `/breach-check` → `/osint-employees` → `/spray`. Hai bước chuẩn bị từ và xếp hạng không phụ thuộc đầu vào của bước lấy tên đăng nhập.

### 1. Tạo danh sách từ theo mục tiêu

`/wordlist-gen <target>` dùng cewler đọc website, bỏ trùng và áp dụng quy tắc hashcat; ví dụ flexdemo thành flexdemo!, Flexdemo, flexdemo123, flexdemo2025.

| Chế độ | Bộ quy tắc | Mục đích theo tài liệu |
|---|---|---|
| minimal | top10_2025, 10 quy tắc | Phép thử thận trọng. |
| balanced, mặc định | best66, 66 quy tắc | Cân bằng lượng thử và tín hiệu. |
| aggressive | OneRuleToRuleThemAll, khoảng 52.000 quy tắc | Chỉ bẻ hash ngoại tuyến, không dùng để spray. |

`strict` là bộ lọc mặc định, bỏ màu CSS, phần URL và token ví dụ trong website tài liệu API như Twilio/Stripe. `loose` giữ mọi từ, phù hợp hơn trang giới thiệu ít tài liệu kỹ thuật. Đầu ra `recon/<target>/wordlists/ranked.txt` thường có 50.000–500.000 ứng viên theo kích thước website.

### 2. Đối chiếu số lần xuất hiện trong dữ liệu rò rỉ

`/breach-check <wordlist>` chỉ gửi 5 ký tự đầu SHA-1 cho HIBP theo k-anonymity, không gửi mật khẩu đầy đủ. Bản gốc mô tả dịch vụ miễn phí, không cần API key.

| Số lần xuất hiện | Cách đọc theo bản gốc |
|---|---|
| 0 | Chưa thấy rò rỉ; có thể là từ riêng công ty hoặc chuỗi ngẫu nhiên. |
| 1–1.000 | Đã được con người dùng nhưng chưa quá phổ biến; tác giả ưu tiên nhóm này. |
| 1.000–1 triệu | Phổ biến, có thể đã được thử nhiều. |
| Hơn 1 triệu | Những giá trị như password/123456; không ưu tiên. |

`--max-count 1000000` bỏ nhóm quá phổ biến. Thời lượng minh họa: khoảng 5 phút cho 10.000 từ, 50 phút cho 100.000. Khi lấy mẫu bằng `--limit N`, kèm `--shuffle`.

### 3. Tìm tên đăng nhập từ nguồn công khai

`/osint-employees <target>` dùng theHarvester, suy tên từ phần trước dấu @ và dùng username-anarchy tạo biến thể. Nguồn mặc định là duckduckgo, brave, yahoo, mojeek, crtsh, certspotter, hackertarget, otx; không tự thu LinkedIn hoặc dùng dịch vụ trả phí DeHashed/IntelX/Shodan.

`--with-linkedin` thêm CrossLinked tìm qua Google/Bing; kiểm tra chính sách trước vì có chương trình cấm nhận diện nhân viên. `--with-pydictor-social` tạo ứng viên từ tên như john2025/john!2024.

Kỳ vọng minh họa: SaaS Mỹ/EU 5–50 email; đơn vị nhà nước kiểu Taipower có thể 0; doanh nghiệp nhỏ địa phương 0–10 email và 0–5 tên. Công ty bảo mật tốt có thể hầu như không công khai email. Hostname tìm qua CT vẫn hữu ích riêng: ví dụ tác giả có 0 email nhưng 59 tên miền con để đưa về `/recon`.

### 4. Thử có giới hạn theo đúng chế độ

`/spray <login-url> --mode <mode>` tạo lần đăng nhập thật nên là bước có tác động lớn nhất trong quy trình.

| Chế độ | Dùng cho | Thành phần chạy |
|---|---|---|
| http-form | Biểu mẫu đăng nhập riêng | Python urllib. |
| oauth | Luồng cấp quyền bằng mật khẩu, `grant_type=password` | Thư viện urllib của Python. |
| o365 | Microsoft 365/Azure AD | TREVORspray. |
| okta | Okta SSO | TREVORspray. |

Các cơ chế bảo vệ được mô tả: phải gõ lại hostname; cảnh báo số lần sai theo số mật khẩu; ghi mọi lần thử vào `recon/<host>/spray/attempts-<ts>.jsonl` với mật khẩu chỉ dạng tiền tố SHA-256; và chạy theo thứ tự một mật khẩu trên mọi người dùng mỗi vòng. Tài liệu nêu `--i-understand` liên quan đến các bước xác nhận này.

## Vì sao cần giới hạn và cảnh báo khóa?

Mặc định `--delay 1800 --jitter 60` là 30 phút mỗi vòng, dao động khoảng 60 giây. Bảng chính sách điển hình của bản gốc: Azure AD và Okta khoảng 10 lần sai trong 10 phút; ứng dụng riêng thường 5–10 mỗi giờ nhưng khác nhau rất nhiều. Các giá trị mặc định là lựa chọn thận trọng của tác giả, không thay việc biết chính sách thật của mục tiêu.

`--aggressive` dùng 60 giây/10 giây, chỉ khi có cho phép rõ ràng; bản gốc cảnh báo dễ kích hoạt smart lockout của O365. `_spray_http_form.py` và `_spray_oauth.py` giữ thứ tự theo vòng; thử hết mật khẩu vào riêng Alice trước sẽ làm tài khoản đó bị khóa nhanh.

## Xác định kết quả thành công

Với http-form, xét theo thứ tự: khớp `--success-regex`; hoặc đã đặt `--fail-regex` nhưng phản hồi không khớp lỗi; hoặc chuyển hướng 3xx ra ngoài trang đăng nhập; nếu không thì chưa thành công. Cách thứ ba có thể báo nhầm khi đăng nhập sai cũng luôn redirect. Bản gốc yêu cầu cung cấp mẫu như `--fail-regex "Invalid|incorrect|wrong"` cho phép thử production.

Với oauth, HTTP 200 có `access_token` trong JSON là dấu hiệu thành công; 4xx, thường 400 invalid_grant/401, là thất bại. Với o365/okta, công cụ đọc đầu ra TREVORspray, mức chi tiết ít hơn hai bộ xử lý riêng.

## Từ thông tin đăng nhập đến kiểm thử có phiên

Bản gốc xem phát hiện chỉ đoán được mật khẩu thường bị chương trình trưởng thành từ chối như lựa chọn mật khẩu của người dùng. Tác động của lỗi quyền hoặc logic phía sau mới cần được chứng minh trong phạm vi cho phép.

Nhánh được tài liệu mô tả chưa nối `/hunt --authenticated-session <cookie>`; khi được phép dùng phiên, phải đưa thủ công vào Burp/curl. Điều này không hủy quy tắc dừng khi có kết quả đầu tiên và không tự mở rộng quyền kiểm thử.

## Giới hạn chính sách cần kiểm tra

- Chính sách phải cho phép rõ, có thể nêu giới hạn tốc độ hoặc chỉ tài khoản thử. Nếu im lặng, hỏi chương trình trước; nếu cấm thì không chạy.
- Bản gốc cấm dùng mật khẩu rõ lấy từ vụ rò rỉ thật để đăng nhập tài khoản sống; quy trình chỉ dùng HIBP hash-prefix để xếp hạng. Đây là giới hạn của phương pháp trong tài liệu.
- Mặc định dừng ở kết quả hợp lệ đầu tiên. `--continue-on-hit` chỉ được tài liệu nêu cho trường hợp cần chứng minh nhiều người cùng mật khẩu mặc định.
- Nếu gây khóa tài khoản, thông báo chương trình kèm thời gian từ nhật ký; không giấu tác động đó.

## Những lỗi thao tác thường gặp

1. **Danh sách quá nhiễu:** loose trên trang tài liệu API có thể tạo 500.000 mục, 95% là CSS/URL/token ví dụ. Ví dụ Twilio: 56.000 loose xuống 34.000 strict, giảm 39%, vẫn giữ flexdemo/webhook/programmable.
2. **Lấy mẫu lệch:** sort -u theo ASCII đặt số trước chữ hoa rồi chữ thường. Limit 5.000 không shuffle có thể chỉ lấy biến thể l33t; dùng shuffle để mẫu đại diện hơn.
3. **Giá trị giữ chỗ:** hỗ trợ cả `{USER}/{USERNAME}` và `{PASS}/{PASSWORD}`. Tên không biết sẽ giữ nguyên trong yêu cầu, không tự báo lỗi chương trình.
4. **theHarvester ghi nhầm thư mục:** -f không bảo đảm ghi vào đường dẫn mong muốn; wrapper đổi vào OUT_DIR trước khi gọi. Chạy tay cũng cần cd đúng nơi.
5. **Không có email:** có thể đơn giản là công ty không công khai; dùng hostname CT như giá trị riêng. Với tên địa phương như ví dụ Taipower, tìm tiếng Anh có thể không phù hợp; chuyển tìm thủ công hoặc bỏ nhánh này.
6. **Python 3.9 urllib:** urlopen nhận context nhưng opener.open không nhận; khi dùng build_opener, gắn SSL context vào HTTPSHandler.

## Checklist vận hành

Trước khi chạy: `/scope <login-host>` hợp lệ; đọc chính sách; lọc strict và xếp hạng HIBP; dùng tên đăng nhập thật thu được, không sao chép users.txt của bài hướng dẫn; giữ delay mặc định nếu chưa được cho nhanh hơn; hiểu thời lượng; chạy `--dry-run` kiểm tra mẫu post-data; và sẵn sàng dừng khi có kết quả.

Trong khi chạy: theo dõi 429, 503 và thời gian tăng mạnh. Nếu mọi phản hồi thành 503 hoặc 200 bất thường, giả định đang bị phát hiện/chặn và dừng. Sau khi có kết quả: dừng, ghi nhận, không tiếp tục đăng nhập sâu hơn. Không có kết quả sau số vòng đã định thì lưu nhật ký rồi chuyển hướng. Nếu nghi khóa tài khoản, báo chương trình kèm mốc thời gian.

## Chọn công cụ và phương án thay thế

| Công đoạn | Công cụ và vai trò |
|---|---|
| Thu từ website | cewler là chính; CeWL dự phòng Ruby; dirtywords khi bỏ sót nội dung động; getjswords bổ sung từ bundle JS. |
| Tạo biến thể | hashcat top10_2025/best66/OneRuleToRuleThemAll là chính; pydictor dành đầu vào OSINT; rsmangler là lựa chọn đơn giản. Bản gốc bỏ wister vì trùng chức năng và Mentalist vì chỉ có GUI. |
| Đối chiếu rò rỉ | HIBP Pwned Passwords hash-prefix là chính; HIBP Breach API v3 tùy chọn, giá ví dụ gốc 3,50 USD/tháng. DeHashed/Intelligence Security không dùng làm nguồn đăng nhập; weakpass 28 GB chỉ cho bẻ hash ngoại tuyến; SecLists là dự phòng khi không có website để lấy từ. |
| OSINT | theHarvester là chính, khoảng 43 nguồn; CrossLinked chỉ bật thêm; username-anarchy tạo hơn 30 dạng. Bỏ LinkedInDumper vì cần tài khoản và nguy cơ bị cấm. NameSpi/Hunter.io tùy điều kiện; Kerbrute chỉ cho mạng nội bộ, không phù hợp mục tiêu BB bên ngoài. |
| Bộ chạy | Module http-form/oauth tích hợp; TREVORspray cho o365/okta. CredMaster là lựa chọn khác với FireProx; SprayingToolkit cho Lync/S4B/OWA. Bản gốc bỏ MSOLSpray/Spray365 vì chức năng đã được công cụ khác bao phủ. |

Gợi ý phối hợp của nguồn: SaaS hiện đại dùng cewler + hashcat top10 + theHarvester không LinkedIn + http-form; Azure/M365 thêm LinkedIn khi được phép và dùng o365; API mobile có thể lấy từ JS ở độ sâu 1 rồi dùng oauth; Kerbrute chỉ thuộc ngữ cảnh pentest mạng nội bộ được cho phép riêng.

## Xem tài liệu chi tiết của công cụ

`poirot/tools/wordlist_engine.sh -h`; `poirot/tools/osint_employees.sh -h`; `poirot/tools/breach_checker.py -h`; `poirot/tools/spray_orchestrator.sh -h`.

## Các hướng dẫn liên quan

bug-bounty cho luồng tổng; web2-recon để tìm điểm đăng nhập; triage-validation để kiểm tra phát hiện trước báo cáo; report-writing cho cách mô tả chuỗi liên quan đến tài khoản.
