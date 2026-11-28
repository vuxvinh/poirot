---
name: bb-methodology
description: "Hướng dẫn bắt đầu và điều phối phiên săn lỗi: xác định mục tiêu, chọn hướng kiểm tra, lập bản đồ ứng dụng, chứng minh tác động rồi xác minh/báo cáo. Giúp chọn bước tiếp theo khi chuyển mục tiêu hoặc bị mắc kẹt, sử dụng manh mối và thời gian có giới hạn thay vì chạy công cụ không có đích."
---

# Phương pháp săn lỗi: cách suy nghĩ và quy trình làm việc

Tài liệu kết hợp tư duy kiểm thử với quy trình có thể quay lại các bước trước. Mục tiêu là chứng minh một kịch bản tấn công cụ thể, không chỉ tìm ra chuỗi trông giống lỗi.

## Phần 1 — Cách đặt câu hỏi và lựa chọn hướng kiểm tra

### Xác định, lựa chọn, thực hiện

Trước khi dùng công cụ, viết “Hôm nay kiểm tra [tính năng/tên miền] để chứng minh [tác động]”, chọn một hoặc hai nhóm lỗi rồi tập trung vào chúng. Năm đích của nguồn là đọc dữ liệu không có quyền, sửa dữ liệu không có quyền, ảnh hưởng khả dụng trong giới hạn chương trình, chiếm tài khoản và chạy lệnh máy chủ.

### Đặt câu hỏi về ranh giới tin cậy

Nút bị khóa ở giao diện có thật sự bị chặn ở máy chủ? Cookie `user_role=user` có được tin khi đổi admin? Giá trong POST có bị kiểm tra lại? Khi script bị chặn, dữ liệu còn đi vào ngữ cảnh HTML khác không? Các ví dụ này nhằm tìm nơi ứng dụng tin dữ liệu do người dùng sửa.

So các tính năng cùng nhóm: A có kiểm tra quyền thì B mới thêm có giữ cùng kiểm tra không? Luồng coupon/điểm/hoàn tiền có nhánh thiếu xử lý không? API v1 có còn hoạt động với quyền yếu hơn v2 không? Đặt giả thuyết rồi thử riêng từng thay đổi như bỏ bước thanh toán/MFA, gửi đồng thời hoặc đổi dạng ID.

### Nhìn vấn đề từ nhiều phía

Kiểm tra ngang bằng token A và ID B; kiểm tra dọc bằng tài khoản thường với chức năng quản trị; xem tham số ẩn debug/discount; xét thứ tự/thời gian và phiên sau xóa; so API mobile với web; và hỏi thiệt hại nghiệp vụ thực tế là gì.

### Nhận biết khác biệt đáng chú ý

Tên userId đổi thành user_id có thể là đoạn mã do nhóm khác viết. Hai phản hồi 403 có JSON khác nhau có thể đi vào backend khác. HTTP 200 nhưng nội dung nhỏ hoặc “just a moment” có thể là WAF chặn mềm, không phải vượt qua được; đối chiếu bằng `bypass_403.sh`. So production với staging, bundle trước/sau thay đổi, phiên bản thư viện/CVE và cách ký webhook của tích hợp bên thứ ba.

### Giữ góc nhìn dài hạn

Bên phòng vệ cần sửa mọi đường lỗi; người kiểm thử cần chứng minh một đường có tác động. Ghi điều bất thường cùng lý do, kiểm tra lại sau và lưu bài học. Điều chưa hiểu đưa vào danh sách “tìm hiểu sau”, học đúng lúc thay vì dừng cả phiên.

### Dùng AI để mở rộng giả thuyết

AI có thể liệt kê vai trò, tài sản, điểm vào, trạng thái và ranh giới; gợi endpoint cùng nhóm, phiên bản cũ, route mobile hoặc role khác; lập ma trận ẩn danh/A/B/phiên cũ/mới/admin/service account; hoặc đề xuất chỗ người viết mã có thể bỏ kiểm tra. Mỗi gợi ý phải chuyển thành một yêu cầu HTTP tái hiện được. Nếu chưa có yêu cầu, khác biệt phản hồi hoặc dữ liệu qua tài khoản, nó vẫn chỉ là giả thuyết.

Câu hỏi hữu ích: mười lỗi ranh giới tin cậy dễ gặp ở tính năng này là gì; endpoint/phương thức/role nào cần so; phép thử nhỏ nhất là gì; và thiếu bằng chứng nào để từ kết quả quét thành báo cáo thật?

### Phân biệt kiểm tra sơ sài với có phương pháp

Tìm cả shadow IT/dev thay vì chỉ tên miền chính; tìm mâu thuẫn thiết kế thay vì chỉ lỗi 500; hiểu bộ lọc khi bị chặn; nối hành vi với tác động; giảm điều kiện tiên quyết; định lượng hậu quả; và khi kiểm tra bản vá, xem nguyên nhân đã sửa đầy đủ chưa, không chỉ chạy lại PoC cũ.

Có hai lối vào: bắt đầu từ một tính năng phức tạp rồi phân tích đầu vào, hoặc bắt đầu từ một nhóm lỗi như IDOR rồi tìm các endpoint có ID phù hợp. Tránh đổi chương trình liên tục; tác giả đề xuất ít nhất hai tuần/30 giờ cho mục tiêu, tối đa 45 phút cho một tham số và luôn có mục tiêu trước khi chạy công cụ.

## Phần 2 — Quy trình thực hiện

Các giai đoạn không bắt buộc đi một chiều. Có thể quay lại lập bản đồ hoặc thu thập khi gặp dữ kiện mới.

### Bước 0: bắt đầu phiên

Xác định mục tiêu, chọn một hoặc hai nhóm lỗi và chọn danh tính. Nếu kiểm tra IDOR/BOLA/nâng quyền/vượt xác thực/mass assignment sau đăng nhập, nạp thông tin phiên một lần theo `docs/auth-sessions.md` để công cụ phía sau dùng chung header và nhật ký có session_id ổn định.

Chọn quét rộng khi mới vào chương trình, phạm vi wildcard hoặc vừa thêm tên miền. Chọn kiểm tra sâu khi đã hiểu webapp, có tên miền con đáng chú ý hoặc đang so quyền giữa tài khoản.

### Bước 1: thu thập thông tin

Quét rộng theo tên miền → DNS → HTTP → cổng → công nghệ. Với tính năng cụ thể, kết hợp truy vấn tìm kiếm, bundle JS, tham số ẩn và bản đồ API. Dùng `/recon target.com`.

Host/công nghệ → lập bản đồ; phần mềm quen như WordPress/Jira → xem CVE và mặc định; S3/Firebase → xem quyền đọc/ghi/liệt kê; 403 hoặc 200 kèm trang chặn → `poirot/tools/bypass_403.sh <url>`, đọc verdict bypassed/needs_review/blocked thay vì chỉ status. Sau 5 phút không có tín hiệu thì chuyển host.

Sau mỗi recon, đưa mọi manh mối vào bảng theo dõi:

```bash
python3 poirot/tools/lead_board.py ingest target.com
python3 poirot/tools/lead_board.py show target.com
python3 poirot/tools/lead_board.py next target.com
# Giải thích định tuyến, ví dụ endpoint GraphQL → skills/graphql-audit.
# Cập nhật trạng thái khi bắt đầu, loại hoặc báo cáo lead.
```

`hunt.py` tự ingest và kiểm tra EOL trừ khi có `--skip-leads`. Khi bắt đầu, loại bỏ hoặc báo cáo, cập nhật trạng thái bằng touch để không quên việc còn mở.

### Bước 2: lập bản đồ và phân tích

Lập sitemap bằng Burp/Caido và JS; xác định cookie/JWT/OAuth/SAML; đi qua đăng ký, thanh toán, đặt lại mật khẩu và xuất dữ liệu; tải JS xem route/bí mật/logic; lập vai trò user/admin/API key; ghi khác biệt về tên, lỗi và thời gian.

JS đáng chú ý → theo dữ liệu từ nơi dùng nhạy cảm về nguồn; OAuth/SAML → checklist tương ứng; API nhận ID → IDOR; luồng tiền/coupon → logic nghiệp vụ; postMessage listener → phân tích DOM và nguồn thông điệp.

### Bước 3: tìm dấu hiệu lỗ hổng

Chọn nhóm theo dữ liệu đang kiểm tra. Nguồn đề xuất quan sát lỗi trước, rồi thời gian, kênh OOB và điều kiện đúng/sai: dấu nháy/template có tạo lỗi; SLEEP có làm chậm; yêu cầu đến listener có xuất hiện; hai điều kiện boolean có trả dữ liệu khác không? Các tín hiệu chỉ dẫn bước tiếp, chưa thay thế bằng chứng tác động.

Hành vi nhẹ như redirect/self-XSS/cookie injection → tìm mắt xích bổ sung. Lỗi đã xác nhận → chứng minh tác động. WAF/CSP hoặc chặn mềm → bypass-403, nhận diện WAF, `waf_encoder.py` và nếu là upload thì `multipart_mutator.py`; giới hạn 5 phút. Lỗi phần mềm đã biết → kiểm tra theo CVE. Sau 20 phút không tiến triển ở endpoint thì đổi hướng.

### Bước 4: chứng minh và làm rõ tác động

Xem lỗi cho đọc/sửa dữ liệu, chiếm phiên/quyền hoặc tác động tài chính nào. Giảm số điều kiện, xác định cần bao nhiêu lần nhấp, ảnh hưởng mọi người hay một role và mức hậu quả nghiệp vụ. Chỉ ghi những mắt xích đã kiểm thử, không nâng mức bằng suy đoán.

### Bước 5: xác minh và báo cáo

Chạy `/validate`, áp dụng bộ 7 câu hỏi và các bước trước gửi. Nếu đạt, dùng `/report` theo HackerOne/Bugcrowd/Intigriti/Immunefi, nêu tác động và yêu cầu tái hiện rõ. Trong khi chờ, có thể kiểm tra thêm lỗi cùng nguyên nhân trong phạm vi; khi có bản vá thì kiểm tra thiếu sót; ghi kết quả bằng `/remember`.

## Phần 3 — Chọn bước tiếp theo và quản lý thời gian

Không tìm được host → quay về nguồn recon khác hoặc truy vấn tìm kiếm. Có host nhưng chưa biết kiểm tra gì → lập bản đồ và xem JS/xác thực. Thử không ra → đổi nhóm lỗi sau 20 phút. Có lỗi nhẹ → xem chuỗi tác động. Một tham số đã tốn 45 phút → dừng. Có API mới → lập bản đồ trước. Có lỗi A → dành khoảng 20 phút tìm endpoint cùng nhóm B, rồi quay lại báo cáo A nếu chưa có B.

### Nhịp đánh giá 20 phút

Hỏi có tiến triển không. Có thì tiếp tục; không thì lần lượt đổi endpoint, tên miền con, nhóm lỗi rồi mục tiêu. Hai tuần không phát hiện gì là thời điểm cân nhắc đổi chương trình theo kinh nghiệm tác giả.

### Chọn công cụ theo công việc

| Công việc | Thứ tự công cụ được nguồn đề xuất |
|---|---|
| Tên miền | subfinder → amass → puredns → httpx: thụ động, DNS rồi HTTP/công nghệ. |
| URL | gau/waymore → katana → uro: kho lưu trữ, crawl rồi bỏ trùng. |
| JS | jsluice/mantra/trufflehog --only-verified: URL, dấu khóa rồi xác minh. |
| Cổng | naabu rộng, rustscan sâu tới 65.535 trên mục tiêu đáng chú ý. |
| Mẫu kiểm tra | nuclei -tags cve rồi -tags takeover. |
| Sau recon | lead_board ingest/show/next/touch và eol_check theo technologies.txt. |
| Tham số | arjun, paramspider, ParamMiner hoặc param_discovery.sh. |
| GraphQL / CI/CD | graphql_audit.sh / cicd_scanner.sh. |
| Mã JS | Tải → jsluice → đọc/grep trong VS Code hoặc Cursor. |
| Truy vấn tìm kiếm | Viết riêng theo mục tiêu, tìm điều công cụ tự động bỏ sót. |
| Fuzz | ffuf -ac và danh sách từ theo mục tiêu bằng cewl. |
| XSS | kxss lọc tham số phản chiếu rồi dalfox. |
| SQLi | ghauri cho tham số kiểu ID và tín hiệu blind. |
| SSRF/XXE/RCE blind | interactsh-client để nhận tín hiệu ngoài kênh phản hồi. |
| WAF/403 | wafw00f → bypass_403.sh → waf_encoder.py → waf_response_analyzer.py. |
| Upload | multipart_mutator.py --file shell --field f để thử cách parser hiểu multipart. |
| Takeover | takeover_scanner.sh hoặc subzy, đối chiếu CNAME. |
| Cloud | cloud_recon.sh và aws CLI, xem quyền bucket rồi danh tính metadata. |
| Bí mật | secrets_hunter.sh hoặc trufflehog --only-verified. |
| Điều phối | python3 poirot/tools/hunt.py --target T; thêm --graphql/--cve-hunt khi cần. |

### Kết thúc phiên

Xem lead_board còn manh mối ưu tiên cao ở new hoặc đã cũ không; lưu dự án Burp/Caido; ghi hành vi lạ chưa khai thác được; ghi cả hướng thất bại để không lặp; dùng /remember và touch mọi mục đã loại hoặc đã báo cáo.
