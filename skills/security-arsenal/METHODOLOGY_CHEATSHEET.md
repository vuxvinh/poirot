<a id="methodology-cheatsheet"></a>

# Bảng tra nhanh cách kiểm tra từng nhóm lỗi

Tổng hợp từ KathanP19/HowToHunt, HolyBugx/HolyTips, daffainfo/AllAboutBugBounty và KingOfBugbounty/KingOfBugBountyTips. Xem REFERENCES.md để tìm bộ nguồn chuyên sâu. Bảng này giúp chọn phép thử tiếp theo trong phạm vi đã được cho phép; kết quả vẫn phải được xác minh.

<a id="per-vuln-quick-checks-try-first-in-order"></a>

## Các phép thử theo nhóm, ưu tiên theo thứ tự

<a id="idor"></a>

### IDOR

Thay ID số/UUID bằng đối tượng của tài khoản B, nhất là PUT/DELETE; xem `?user_id=1&user_id=2`; đổi token giữa hai tài khoản và gửi cùng yêu cầu. Tìm ID cả trong JSON, biến GraphQL và frame WebSocket, không chỉ URL. Xem thêm mass assignment qua trường role, như mẫu PATCH `/api/users/1 {"role":"admin"}`.

<a id="xss"></a>

### XSS

Xem tham số phản chiếu và cách mã hóa ký tự; theo dõi innerHTML/eval/document.write/location.hash/postMessage cho DOM XSS; kiểm tra dữ liệu lưu như bio, bình luận, EXIF, tên hiển thị, ticket. Nguồn minh họa script, SVG/animate, MathML và ngữ cảnh đóng/mở script để kiểm tra parser, nhưng phải xác nhận mã chạy ở nơi dữ liệu thực sự được dùng.

<a id="ssrf"></a>

### SSRF

Đối chiếu localhost dưới các dạng `http://127.0.0.1`, `http://localhost`, `http://[::]`, `http://0.0.0.0`; metadata `http://169.254.169.254/latest/meta-data/iam/security-credentials/`; URL chuyển hướng; DNS đổi kết quả; khác biệt parser như `http://127.0.0.1#@target.com` hoặc `http://2130706433`. Với upload, webhook và tạo PDF, nguồn dùng interactsh-client để quan sát qua OOB.

<a id="open-redirect"></a>

### Open redirect

Tìm redirect/next/return/continue/dest. Các dạng nguồn dùng để so cách phân tích gồm `//evil.com`, `https:evil.com`, hostname lồng target.com.evil.com và đường dẫn tương đối có dấu gạch chéo ngược. Chuỗi tác động cần xem thêm `redirect_uri=https://attacker.com` trong OAuth và việc mã/token thực sự bị chuyển đi.

<a id="sqli"></a>

### SQLi

So dấu nháy với lỗi SQL, điều kiện đúng/sai và độ trễ; nguồn có SLEEP/pg_sleep, chuỗi truy vấn nối và ghauri/sqlmap với `--level=5 --risk=3`. Đừng dừng ở lỗi 500 hoặc sleep. Nhận diện DBMS để chọn cú pháp tương ứng: MSSQL/WAITFOR, MySQL/SLEEP, PostgreSQL/pg_sleep, Oracle/dbms_pipe.

Mẫu xác minh nguồn đi từ ORDER BY đếm cột, UNION SELECT xác định cột hiển thị, đọc một giá trị như @@version/version()/current_user rồi chứng minh dữ liệu nhạy cảm trong phạm vi. Các hàm tổng hợp GROUP_CONCAT/STRING_AGG/LISTAGG tùy DBMS. Nguồn lưu ý thao tác host như xp_cmdshell/COPY…FROM PROGRAM/INTO OUTFILE thường ngoài phạm vi bug bounty: chỉ ghi nhận khả năng khi có đủ điều kiện, không tự chạy.

<a id="csrf"></a>

### CSRF

Tìm POST/PUT/DELETE thay trạng thái, xem Authorization, anti-CSRF token và SameSite. PoC nguồn dùng form HTML tự submit; với JSON, so Content-Type text/plain và cách server đọc body. Cần chứng minh thao tác nhạy cảm thực sự bị thực hiện trong phiên nạn nhân kiểm thử.

<a id="oauth"></a>

### OAuth

Kiểm tra redirect_uri có bị đổi host; state có thiếu hoặc cố định; token của implicit flow có bị đưa tới nơi khác qua nội dung nhúng; PKCE có được bắt buộc; và tình huống đăng ký trước email nạn nhân ở IdP theo mẫu pre-account takeover của nguồn. Phải chứng minh chuỗi thay vì chỉ nêu tên tình huống.

<a id="race-conditions"></a>

### Race condition

Ví dụ gốc thử 50 yêu cầu rút đồng thời để xem số dư âm, 100 lần dùng coupon một lần và 50 lần đăng ký cùng tên. Công cụ gợi ý là ffuf -p hoặc fuzzer goroutine; các vòng Bash chạy nền không mặc nhiên tạo đúng mức đồng thời mong muốn.

<a id="file-upload"></a>

### Upload tệp

Đối chiếu tên `shell.php.jpg`, `shell.php%00.jpg`, `shell.PHP`, `shell.phtml`; MIME header với nội dung thật; SVG chứa JavaScript; tệp polyglot PNG/PHP; và tên bên trong ZIP/tar như `../../../etc/passwd`. Tác động phụ thuộc cách lưu, giải nén và phục vụ tệp.

<a id="subdomain-takeover"></a>

### Chiếm quyền tên miền con

Chạy `poirot/tools/takeover_scanner.sh --recon recon/<target>`; đọc `dig CNAME suspect.target.com`; đối chiếu thông báo tài nguyên không tồn tại với hướng dẫn từng nhà cung cấp ở EdOverflow/can-i-take-over-xyz. CNAME trỏ dịch vụ ngoài chưa tự chứng minh nhận lại được tài nguyên.

<a id="mfa-bypass"></a>

### MFA

Các phép thử nguồn gồm đổi success:false thành true trong phản hồi, vào URL sau MFA bằng cookie trước MFA, xem giới hạn OTP, gửi lại OTP hết hạn và kiểm tra đường backup-code khi chỉ quảng bá TOTP. Thay phản hồi ở client chưa đủ; phải đối chiếu quyền thật ở máy chủ. Ví dụ một triệu mã cho OTP sáu số trong nguồn mô tả không gian thử, không thay giới hạn chương trình.

<a id="high-ev-recon-one-liners"></a>

## Các lệnh thu thập thông tin ngắn

Khối dưới lần lượt trích endpoint từ JS, tìm tên miền kèm ảnh, tìm dấu bí mật GitHub, tham số ẩn và kiểm tra yêu cầu đồng thời:

```bash
# Tìm JS được tải, trích endpoint rồi kiểm phản hồi 200/403 theo quyền.
gau target.com | grep '\.js$' | xargs -I{} curl -s {} | linkfinder -d -o cli | tee endpoints.txt

# Ghép tìm subdomain, probe host và chụp ảnh trong một lượt công cụ.
subfinder -d target.com -all -silent | httpx -silent | aquatone -out aquatone/

# Tìm chuỗi có thể là secret trong repo public của tổ chức qua từ khóa phù hợp.
GitDorker -tf tokens.txt -q '<org-name>' -d dorks/alldorks.txt -o dork.json

# Tìm tham số chưa biết ở endpoint đang trả 200.
arjun -u 'https://target.com/api/v2/users/123' -m GET --headers 'Authorization: Bearer ...'

# Mẫu thử tranh chấp bằng curl/xargs; giới hạn tốc độ theo chương trình.
seq 1 100 | xargs -P50 -I{} curl -sk -X POST 'https://target.com/api/redeem' -d 'coupon=ABC123'
```

<a id="always-check-even-when-target-looks-dead"></a>

## Vẫn nên đối chiếu khi mục tiêu ít tín hiệu

Các đường `/.git/config`, `/.env`, `/server-status`, `/actuator`, `/.DS_Store`, `/swagger.json`, `/api-docs`; so `/api/v1`, `/api/v2`, `/api/internal`; đọc robots.txt/sitemap.xml; xem khác biệt HTTP/2 và HTTP/1 qua CDN; và quyền kiểm tra Origin của WebSocket. Chỉ đưa các điểm trong phạm vi sang bước kiểm thử tiếp.
