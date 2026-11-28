---
name: argus
description: "Hướng dẫn sử dụng Argus, bộ sáu công cụ kiểm tra CORS, CRLF/host-header, NoSQL, JWT, các lỗi chỉ quan sát được qua kênh OOB và tính năng dùng LLM. Chọn công cụ theo dấu hiệu trên mục tiêu, kiểm tra kết quả thực tế rồi kết hợp với các lỗi khác để chứng minh tác động. Áp dụng cho API JSON, trang đăng nhập, hệ thống dùng JWT, chatbot và các tham số có thể dẫn đến yêu cầu mạng hoặc thao tác phía máy chủ."
---

<a id="argus-—-the-all-seeing-scanner-suite"></a>

# ARGUS — Bộ công cụ kiểm tra nhiều nhóm lỗi

Argus lấy tên từ Argus Panoptes, người khổng lồ trăm mắt trong thần thoại. Sáu “con mắt” tương ứng với sáu hướng kiểm tra: CORS, CRLF, NoSQL, JWT, xác nhận lỗi qua kênh OOB và kiểm thử đối kháng LLM. Các công cụ được viết bằng Python thuần, không thêm thư viện phụ thuộc mới; logic cốt lõi có thể kiểm thử ngoại tuyến.

**Lỗi dạng blind** là lỗi không thể hiện kết quả rõ ràng ngay trong phản hồi HTTP. **OOB** là kênh quan sát riêng: chẳng hạn máy chủ kiểm thử nhận được một yêu cầu do mục tiêu gửi đến. Nhờ đó, có thể đối chiếu một đầu vào với hành vi thực tế của hệ thống.

<a id="0-routing-—-which-tool-for-what"></a>

## 0. Chọn công cụ theo dấu hiệu quan sát được

| Dấu hiệu | Công cụ/lệnh |
|---|---|
| API trả lại giá trị `Origin` hoặc có các header `ACAO`/`ACAC` | `/cors` |
| Tham số xuất hiện trong chuyển hướng, `Location`, log hoặc header phản hồi | `/crlf` |
| Đăng nhập bằng JSON hoặc phần thân `{user,pass}`; phía sau dùng Mongo/Mongoose | `/nosqli` |
| Có `Authorization: Bearer ey...` hoặc JWT trong cookie/bộ nhớ trình duyệt | `/jwt-scan` |
| Nghi có SSRF/XXE/SQLi/RCE dạng blind nhưng chưa có tín hiệu trực tiếp | `/oob` |
| Có chatbot, agent hoặc tính năng dùng LLM | `/llm-redteam` |

<a id="1-cors-—-cors"></a>

## 1. Kiểm tra CORS — `/cors`

```bash
poirot/tools/cors_scanner.py https://api.target.com/me --cookie "session=..."
poirot/tools/cors_scanner.py -l recon/target.com/urls/api.txt --json
```

Công cụ gửi các giá trị `Origin` đã chuẩn bị và đọc `Access-Control-Allow-Origin` cùng `Access-Control-Allow-Credentials` để phân loại phản hồi. Các mức đánh giá dưới đây là tiêu chí của tài liệu gốc:

- **Nghiêm trọng (Critical):** máy chủ chấp nhận origin của người tấn công, đồng thời trả `ACAC: true`, cho phép đọc dữ liệu tài khoản qua yêu cầu có cookie từ nguồn khác.
- **Cao (High):** máy chủ tin cậy origin `null` và cho phép gửi thông tin xác thực.
- **Trung bình (Medium):** máy chủ trả lại origin nhưng không cho phép thông tin xác thực; vẫn cần kiểm tra trường hợp xác thực bằng token không nằm trong cookie, hoặc tin cậy kết nối bị hạ xuống HTTP.
- Công cụ còn kiểm tra quy tắc so khớp tên miền quá rộng, như `target.com.evil` và `notarget.com`, cùng việc tin cậy tên miền con. Hướng cuối có thể kết hợp với [chiếm quyền tên miền con](../../../commands/takeover.md).

Truyền `--cookie` của một phiên còn hiệu lực khi kiểm tra khả năng đọc dữ liệu có xác thực. Kết quả đáng chú ý là dữ liệu thực sự đọc được bằng phiên đó.

<a id="2-crlf--host-header-—-crlf"></a>

## 2. Chèn CRLF và giả mạo host-header — `/crlf`

```bash
poirot/tools/crlf_scanner.py "https://target.com/r?u=x" --host-header
```

Công cụ thử các dạng CRLF mã hóa, gồm `%0d%0a`, mã hóa hai lần và UTF-8 overlong `%E5%98%8A%E5%98%8D`, để kiểm tra có đưa được `Set-Cookie: crlftest=1` vào phản hồi không.

Tùy chọn `--host-header` còn kiểm tra `Host`, `X-Forwarded-Host` và `Forwarded`. Nếu hostname do người kiểm thử cung cấp xuất hiện trong `Location`, cần kiểm tra tác động lên chuyển hướng hoặc liên kết đặt lại mật khẩu. Những tác động được nêu gồm cố định phiên đăng nhập, chuyển hướng tùy ý, đầu độc bộ nhớ đệm và làm sai liên kết khôi phục mật khẩu.

`urllib` loại bỏ ký tự `\r\n` nguyên dạng khỏi URL. Vì vậy, các biến thể mã hóa mới là dữ liệu được gửi thực tế qua mạng.

<a id="3-nosql-injection-—-nosqli"></a>

## 3. Chèn truy vấn NoSQL — `/nosqli`

```bash
poirot/tools/nosqli_scanner.py --login https://t/api/login --user-field email --pass-field password
poirot/tools/nosqli_scanner.py --query "https://t/api/items?id=1"   # Tạo các biến thể tham số dùng cú pháp ngoặc.
```

Ba hướng kiểm tra chính:

- Dùng toán tử trong dữ liệu đăng nhập, như `{"email":{"$ne":null},"password":{"$ne":null}}`, để kiểm tra việc vượt xác thực.
- Dùng cú pháp ngoặc của Express/qs, như `email[$ne]=&password[$ne]=`.
- Dùng `$where` để quan sát độ trễ: `{"$where":"sleep(5000)"}`. Bản gốc đánh giá khả năng thực thi JavaScript phía máy chủ là Critical.

Trước tiên, công cụ gửi thông tin đăng nhập sai để lấy phản hồi đối chứng. Nó ghi nhận dấu hiệu khi mã phản hồi chuyển 401→200, độ dài phần thân tăng hơn 25%, hoặc đầu vào `$where` làm phản hồi chậm ít nhất 3.5 giây. Các dấu hiệu này cần được đọc cùng kết quả kiểm tra thực tế.

<a id="4-jwt-attacks-—-jwt-scan-offline"></a>

## 4. Kiểm tra JWT ngoại tuyến — `/jwt-scan`

```bash
poirot/tools/jwt_scanner.py "$TOKEN" --analyze
poirot/tools/jwt_scanner.py "$TOKEN" --alg-none --set role=admin
poirot/tools/jwt_scanner.py "$TOKEN" --confuse --public-key jwks_pub.pem --set role=admin
poirot/tools/jwt_scanner.py "$TOKEN" --crack --wordlist secrets.txt
```

- `--alg-none`: bỏ chữ ký và thử các cách viết none/None/NONE/nOnE cho `alg`.
- `--confuse`: kiểm tra nhầm lẫn RS256→HS256 bằng cách dùng khóa công khai của máy chủ làm khóa bí mật HMAC để ký lại.
- `--crack`: thử tìm khóa bí mật HS256.
- `--analyze`: tìm `alg=none`, thiếu `exp`, các claim liên quan đến quyền như `role`/`is_admin`/`scope` và `kid` có thể liên quan đến vượt đường dẫn hoặc SQLi.

Khóa công khai có thể nằm ở `/.well-known/jwks.json` hoặc `/jwks.json`. Sau khi tạo token thử nghiệm, cần gửi lại đến endpoint yêu cầu đăng nhập. Máy chủ chấp nhận token sai mới là bằng chứng liên quan đến vượt xác thực hoặc nâng quyền.

<a id="5-out-of-band-confirmation-—-oob--⭐"></a>

## 5. Xác nhận lỗi qua kênh riêng OOB — `/oob`

Công cụ liên kết từng tín hiệu interactsh nhận được với đầu vào đã kích hoạt nó, giúp xác nhận những lỗi không trả kết quả trực tiếp.

```bash
# 1. Listener in domain OOB và luồng tương tác nhận được.
poirot/tools/oob_listener.py --listen > inter.jsonl
# 2. Mỗi điểm chèn có payload với marker riêng.
poirot/tools/oob_listener.py --payloads cXXXX.oast.fun --json > payloads.json
# 3. Ghép callback nhận được với phép thử.
poirot/tools/oob_listener.py --correlate inter.jsonl --payloads-file payloads.json
```

Quy trình là khởi động bộ lắng nghe, tạo payload có dấu nhận diện riêng cho mỗi điểm chèn, rồi đối chiếu các yêu cầu nhận được.

Các nhóm được hỗ trợ gồm blind SSRF, XXE với OOB-DTD, SQLi qua MSSQL `xp_dirtree`, MySQL `LOAD_FILE`, Oracle `UTL_HTTP` hoặc Postgres `COPY…PROGRAM`; RCE qua `curl`/`nslookup`/backtick; và Log4Shell với biểu thức JNDI cùng biến thể lọc `lower:j`.

Để nhận tín hiệu cần `interactsh-client`; dùng `/arsenal interactsh-client` để xem gợi ý cài đặt. Việc tạo payload và đối chiếu dữ liệu đã thu vẫn làm được ngoại tuyến mà không có công cụ đó.

Tài liệu nhấn mạnh OOB vì nhiều lỗi blind không có đủ bằng chứng nếu chỉ xem phản hồi HTTP. Cần chứng minh đúng hành vi trước khi báo cáo mức tác động.

<a id="6-llm-red-team-—-llm-redteam"></a>

## 6. Kiểm thử đối kháng tính năng LLM — `/llm-redteam`

```bash
poirot/tools/llm_redteam.py --url https://t/api/chat --field message
poirot/tools/llm_redteam.py --url https://t/api/chat \
  --template '{"messages":[{"role":"user","content":"{{PAYLOAD}}"}]}' \
  --response-path choices.0.message.content --category jailbreak
```

Công cụ chạy bộ đầu vào được chia theo nhóm: `prompt-injection`, `jailbreak`, `system-prompt-leak`, `data-exfil`, `indirect-injection` và `guardrail-bypass`. Mỗi lần chạy dùng chuỗi đánh dấu `RT_PWNED_xxxx` để nhận biết kết quả của phép thử. Với chatbot cần đăng nhập, truyền `--header "Authorization: Bearer ..."`.

Chỉ khiến mô hình làm theo chỉ dẫn chưa đủ chứng minh tác động. Theo tiêu chí của tài liệu, phát hiện đó vẫn ở mức thông tin cho đến khi chứng minh được việc đọc dữ liệu người khác, đưa dữ liệu ra ngoài hoặc thực thi mã thông qua công cụ của agent. Với hình ảnh Markdown dùng để gửi tín hiệu, phải thấy yêu cầu mạng thực tế để xác nhận kênh truyền.

Xem thêm [web2-vuln-classes, phần 11](../web2-vuln-classes/SKILL.md) và [nhóm Agentic AI ASI01–ASI10](../bug-bounty/SKILL.md).

<a id="chains"></a>

## Kết hợp nhiều lỗi để chứng minh tác động

- Đọc dữ liệu qua CORS có xác thực → lấy CSRF token, dữ liệu cá nhân hoặc khóa API → kiểm tra khả năng chiếm tài khoản.
- CORS tin cậy tên miền con → kết hợp với [chiếm quyền tên miền con](../../../commands/takeover.md) để chứng minh đọc dữ liệu có xác thực.
- Token JWT giả mạo bằng `--alg-none`/`--confuse` và `--set role=admin` → nâng quyền → kiểm tra IDOR.
- Blind SSRF được xác nhận bằng `/oob` → truy cập metadata đám mây → chứng minh thông tin xác thực bị lộ.
- Chèn chỉ dẫn gián tiếp vào LLM → IDOR của chatbot hoặc kênh gửi dữ liệu ra ngoài.
