# Hướng dẫn poirot

## Cài từ mã nguồn

Mở terminal tại thư mục poirot có `pyproject.toml`:

```bash
python -m pip install -e .
python -m poirot --help
python -m poirot setup
```

Xem [hướng dẫn cài đặt](../SETUP.md) và [README](../../README.md). Các command slash cần môi trường AI tích hợp các tệp `commands/` và `skills/`.

## Tra cứu command

Các file riêng giải thích đầy đủ cách dùng. Bảng dưới gom cả command mới trong checkout thay cho chỉ giữ con số cũ:

| Lệnh | Mục đích/cú pháp |
|---|---|
| `/arsenal` | Xem công cụ bug bounty nào đã được cài trên máy và cách cài những công cụ còn thiếu. Dùng khi chuẩn bị máy mới hoặc kiểm tra khả năng tùy chọn của toolkit. Cú pháp: /arsenal hoặc /arsenal <tool-name>. |
| `/autopilot` | Điều phối phiên săn lỗi qua kiểm tra scope, recon, xếp ưu tiên, kiểm thử, xác minh và tạo bản nháp báo cáo, với điểm dừng tùy chọn. Cú pháp: /autopilot target.com [--paranoid\|--normal\|--yolo]. |
| `/breach-check` | Xếp wordlist bằng số lần xuất hiện trong dữ liệu Pwned Passwords của HIBP, dùng tiền tố 5 ký tự SHA-1 thay cho gửi mật khẩu. Cú pháp: /breach-check <wordlist> [--min-count N] [--max-count N] [--with-counts]. |
| `/bypass-403` | Đối chiếu phản hồi 403/401 bằng biến thể header, path, method, Content-Type và fingerprint WAF. Dùng byp4xx nếu có, dự phòng ma trận curl hơn 38 phép thử. Cú pháp: /bypass-403 <url> hoặc /bypass-403 -l <urls-file>. |
| `/chain` | Từ lỗi A đã xác nhận, tìm B/C liên quan và kiểm chứng khả năng nối thành chuỗi có tác động lớn hơn. Ví dụ IDOR→ATO, SSRF→metadata cloud, redirect→OAuth. Cú pháp: /chain. |
| `/cloud-recon` | Tìm tài nguyên lưu trữ cloud và IP máy chủ gốc của mục tiêu bằng S3Scanner, cloud_enum và CloudFail hoặc phương án DNS dự phòng. Cú pháp: /cloud-recon --keyword <name> hoặc /cloud-recon --cf-bypass <domain>. |
| `/cors` | Kiểm tra CORS: phản chiếu origin tùy ý, tin origin null, đọc dữ liệu có phiên, so khớp domain yếu và hạ giao thức HTTPS xuống HTTP. Cú pháp: /cors <url> [--cookie "session=..."] hoặc /cors -l urls.txt. |
| `/crlf` | Kiểm tra CRLF/HTTP response splitting và host-header injection: chèn Set-Cookie, ảnh hưởng cache hoặc liên kết reset. Cú pháp: /crlf <url> [--host-header] hoặc /crlf -l urls.txt. |
| `/dashboard` | Mở dashboard web cục bộ để xem lead, recon, finding, báo cáo, ảnh chụp và hunt memory tại một nơi. Cú pháp: /dashboard [--port 8777] hoặc /dashboard --export dashboard.html. |
| `/domxss` | Xác nhận DOM XSS bằng Chromium không giao diện: chèn payload có dấu riêng vào tham số và URL fragment, phân biệt phản chiếu với mã thực sự chạy. Cú pháp: /domxss "<url>" [--params q,name] [--shot out.png]. |
| `/hunt` | Chạy kiểm thử lỗ hổng bằng poirot/tools/hunt.py, gọi vuln_scanner.sh trên dữ liệu recon. Nếu chưa có thư mục recon thì chạy recon trước. Cú pháp: /hunt target.com. |
| `/intel` | Lấy thông tin phục vụ kiểm thử khi cần: CVE, báo cáo công khai, tính năng mới và ngữ cảnh từ hunt memory. Dùng learn.py và MCP HackerOne nếu có. Cú pháp: /intel target.com. |
| `/jwt-scan` | Phân tích và tạo biến thể JWT ngoại tuyến: alg:none, nhầm RS256/HS256, dò secret yếu và xem claim. Cú pháp: /jwt-scan <token> [--analyze\|--alg-none\|--confuse --public-key pub.pem\|--crack --wordlist f]. |
| `/llm-app-audit` | Kiểm tra hộp đen ứng dụng AI agent đang chạy: điều khiển tool call, bộ nhớ chéo phiên, lợi dụng quyền qua công cụ kết nối, IDOR giữa agent và hành động thiếu xác nhận. Cú pháp: /llm-app-audit <agent-url-or-product>. |
| `/llm-redteam` | Chạy bộ tình huống kiểm thử LLM theo nhóm: prompt injection, jailbreak, lộ prompt, lấy dữ liệu, chỉ dẫn gián tiếp và vượt bộ lọc. Dùng token đánh dấu để nhận diện phản hồi. Cú pháp: /llm-redteam --url <chat-endpoint> --field message [--category jailbreak]. |
| `/memory-gc` | Xem dung lượng và luân chuyển audit.jsonl, patterns.jsonl, journal.jsonl trong hunt-memory. Giới hạn kích thước mỗi tệp và số bản lưu cũ. |
| `/nosqli` | Kiểm tra NoSQL injection kiểu JSON/toán tử trên MongoDB, Mongoose và hệ tương tự: $ne/$gt, query dấu ngoặc, blind $where. Cú pháp: /nosqli --login <url> --user-field email --pass-field password. |
| `/oob` | Xác nhận lỗi blind bằng kênh ngoài: tạo payload có dấu riêng và ghép callback interactsh với điểm chèn tương ứng. Hỗ trợ SSRF, XXE, SQLi, RCE, Log4Shell. Cú pháp: /oob --payloads <oob-domain>, /oob --listen hoặc /oob --correlate inter.jsonl --payloads-file p.json. |
| `/oracle` | Học từ kết quả hunt memory của bạn để chấm và xếp ưu tiên lead. Cú pháp: /oracle train, /oracle rank <target>, /oracle score --class idor --url <u> hoặc /oracle eval. |
| `/osint-employees` | Thu thập email/tên nhân viên từ nguồn công khai rồi tạo biến thể username để chuẩn bị kiểm thử được cấp phép. LinkedIn và pydictor là tùy chọn bật riêng. Cú pháp: /osint-employees <target.com> [--with-linkedin] [--with-pydictor-social]. |
| `/param-discover` | Tìm tham số HTTP ẩn bằng Arjun hoặc x8 để đặt giả thuyết IDOR, SSRF, LFI, redirect và lỗi quyền. Cú pháp: /param-discover <url> hoặc /param-discover -l <urls-file>. |
| `/pickup` | Tiếp tục phiên kiểm tra trước: xem lịch sử, endpoint chưa thử và gợi ý từ bộ nhớ. Cú pháp: /pickup target.com. |
| `/poc` | Đóng gói bằng chứng tái hiện: request/response, curl, HAR, ảnh tùy chọn và evidence.md, mặc định che secret. Cú pháp: /poc capture <url> [-H ...] hoặc /poc from-request req.txt [--response resp.txt]. |
| `/portscan` | Lập danh sách cổng mở và dịch vụ ngoài HTTP như SSH, cơ sở dữ liệu, Redis, Docker API, RDP. Cú pháp: /portscan <host> [--top 1000] [-p 22,6379] hoặc /portscan -l hosts.txt. |
| `/recon` | Chạy recon bằng poirot/tools/recon_engine.sh: tìm subdomain, host sống, công nghệ, cổng, URL, JS, thư mục/tham số, config lộ và workflow CI/CD. Nhận domain, IP, CIDR hoặc tệp danh sách. Cú pháp: /recon target.com. |
| `/remember` | Lưu finding hoặc bài học nghiên cứu vào hunt memory. Tự điền từ ngữ cảnh và kết quả /validate nếu có. Cú pháp: /remember. |
| `/report` | Tạo bản báo cáo cho HackerOne, Bugcrowd, Intigriti hoặc Immunefi, gồm PoC, tác động, CVSS 3.1 và cách sửa. Chạy /validate trước. Cú pháp: /report. |
| `/sast` | Chạy Semgrep trên JavaScript/mã nguồn đã thu thập rồi đưa kết quả về mức nghiêm trọng và độ tin cậy của toolkit. Cú pháp: /sast <path> [--config p/xss,p/jwt] [--json]. |
| `/scan-cves` | Quét tập trung template nuclei về CVE trên host/tệp mục tiêu hoặc thư mục recon, có thể lọc theo năm. Nếu có log4j-scan thì chạy thêm cho hệ Java cũ. Cú pháp: /scan-cves <host-or-file> [--year 2024] hoặc /scan-cves --recon <recon-dir>. |
| `/scope-aggregate` | Tổng hợp tài nguyên trong scope của một chương trình từ HackerOne, Bugcrowd, Intigriti, YesWeHack và Immunefi bằng bbscope hoặc bounty-targets-data. Cú pháp: /scope-aggregate <program-handle> [--platform h1\|bc\|it\|ywh\|imf\|all]. |
| `/scope` | Đối chiếu tài nguyên với phạm vi chương trình trước khi kiểm thử/báo cáo: danh sách cho phép, loại trừ, quyền sở hữu và đường dẫn. Cú pháp: /scope <asset>. |
| `/screenshot` | Chụp các host đang hoạt động để sàng lọc bằng hình ảnh và lưu bằng chứng. Tạo gallery HTML xem được cục bộ. Cú pháp: /screenshot -l urls.txt -o shots/ hoặc /screenshot -u https://admin.target.com -o shots/. |
| `/secrets-hunt` | Tìm credential lộ trong thư mục, lịch sử Git, bundle JS của recon hoặc tổ chức GitHub. Dùng trufflehog, noseyparker, gitleaks; nếu thiếu thì tìm regex. Cú pháp: /secrets-hunt --filesystem <dir> \| --git <repo> \| --js-bundle <recon-dir> \| --github-org <org>. |
| `/spray` | Password spray theo vòng, có xác nhận hostname, cảnh báo khóa tài khoản và audit. Hỗ trợ http-form, OAuth password grant, O365/Okta qua TREVORspray. Mặc định cách vòng 30 phút và jitter 60 giây. Cú pháp: /spray <url> --mode <mode> --users <file> --passes <file>. |
| `/surface` | Xếp thứ tự những nơi nên kiểm tra trên mục tiêu từ dữ liệu recon và bộ nhớ các phiên trước. Gọi agent recon-ranker. Cú pháp: /surface target.com. |
| `/takeover` | Tìm subdomain takeover từ CNAME/tài nguyên bỏ trống. Dùng dnsReaper, dự phòng subjack hoặc curl với chữ ký dịch vụ. Cú pháp: /takeover <subdomains-file> hoặc /takeover --recon <recon-dir>. |
| `/token-scan` | Rà token/meme coin EVM và Solana: hidden mint, honeypot, phí, LP, quyền còn giữ, bonding curve, renounce giả và cơ chế khuếch đại sandwich. Chạy regex scanner rồi đọc tám nhóm thủ công. Cú pháp: /token-scan <contract_path_or_dir> [--chain solana]. |
| `/triage` | Sàng lọc nhanh finding bằng 7 câu hỏi trước khi viết báo cáo. Dùng cho quyết định tiếp tục hay loại giả thuyết; nhẹ hơn /validate. Cú pháp: /triage. |
| `/validate` | Xác minh finding trước khi viết báo cáo bằng 7 câu hỏi, danh sách loại và 4 cửa rà soát. Kết quả PASS hoặc KILL kèm lý do. Cú pháp: /validate. |
| `/verify` | Đọc gói PoC và kiểm chứng lại finding: chỉ PROVEN được chuyển sang báo cáo; REFUTED, UNPROVEN, INCONCLUSIVE được giữ lại. Cú pháp: /verify check <bundle-dir> [--marker "signal"] hoặc /verify sweep [root]. |
| `/web3-audit` | Rà hợp đồng theo mười nhóm: kế toán lệch trạng thái, quyền, đường xử lý thiếu, biên, oracle, ERC4626, reentrancy, flash loan, replay chữ ký và proxy. Có bước chọn mục tiêu và mẫu PoC Foundry. Cú pháp: /web3-audit <contract.sol>. |
| `/wordlist-gen` | Tạo wordlist mật khẩu theo từ trên website công ty: cewler thu từ, loại trùng/lọc độ dài rồi hashcat tạo biến thể. Lưu recon/<target>/wordlists/. Cú pháp: /wordlist-gen <target> [--depth N] [--mode minimal\|balanced\|aggressive]. |

<a id="what-it-finds"></a>

## Những nhóm lỗi được tài liệu hướng dẫn

“Có hướng dẫn” và “có scanner tự xác nhận” là hai mức khác nhau; xem CAPABILITY-GAPS.md. Tiền thưởng dưới giữ khoảng minh họa trong nguồn, không bảo đảm mức chi trả hiện hành.

### 26 nhóm Web2

| Nhóm | Khoảng thưởng nguồn nêu |
|---|---|
| IDOR/BOLA | $500–$5K |
| Vượt xác thực/quyền | $1K–$10K |
| XSS lưu trữ/phản chiếu/DOM | $500–$5K |
| SSRF | $1K–$15K |
| Logic nghiệp vụ | $500–$10K |
| Race condition | $500–$5K |
| SQL injection | $1K–$15K |
| OAuth/OIDC | $500–$5K |
| Upload dẫn tới RCE | $500–$10K |
| GraphQL vượt quyền | $1K–$10K |
| LLM/prompt injection có tác động | $500–$10K |
| API: gán thuộc tính hàng loạt/JWT/CORS | $500–$5K |
| Chiếm tài khoản | $1K–$20K |
| SSTI | $2K–$10K |
| Subdomain takeover | $200–$5K |
| Cloud/hạ tầng lộ quyền/dữ liệu | $500–$20K |
| Làm lệch cách phân tích yêu cầu HTTP (request smuggling) | $5K–$30K |
| Cache poisoning | $1K–$10K |
| Vượt xác thực MFA/2FA | $1K–$10K |
| SAML/SSO | $2K–$20K |
| Lộ dữ liệu qua lỗi/chế độ gỡ lỗi | $200–$5K |
| CSS injection | $500–$5K |
| LFI tới RCE | $1K–$15K |
| Deserialization không an toàn | $5K–$30K |
| Dependency confusion/chuỗi cung ứng | $1K–$20K |
| Padding oracle/dùng mật mã sai | $2K–$20K |

### 10 nhóm Web3

| Nhóm | Khoảng nguồn nêu |
|---|---|
| Kế toán lệch trạng thái | $50K–$2M |
| Thiếu kiểm tra quyền | $50K–$2M |
| Đường xử lý thiếu bước | $50K–$2M |
| Biên một đơn vị | $10K–$100K |
| Thao túng oracle | $100K–$2M |
| Thao túng tỷ lệ cổ phần ERC4626 | $50K–$500K |
| Reentrancy | $10K–$500K |
| Chuỗi dùng flash loan | $100K–$2M |
| Replay chữ ký | $10K–$200K |
| Proxy/nâng cấp | $50K–$2M |

## Agent chuyên trách

| Agent | Vai trò |
|:---|:---|
| `recon-agent` | Tìm subdomain, host sống, URL và dấu hiệu công nghệ |
| `recon-ranker` | Xếp nơi có giá trị kiểm tra cao lên trước |
| `report-writer` | Viết báo cáo mở bằng tác động, có bằng chứng tái hiện |
| `validator` | Bộ 7 câu hỏi và 4 cửa rà soát trước gửi |
| `web3-auditor` | Rà hợp đồng theo 10 nhóm lỗi |
| `chain-builder` | Từ A đã xác nhận, tìm B/C có thể nối tác động |
| `autopilot` | Điều phối cả quy trình với điểm dừng kiểm tra |
| `token-auditor` | Rà quyền/cơ chế rug pull và bảo mật token/meme coin |
| `credential-hunter` | Chuẩn bị wordlist→OSINT→breach-check, dừng trước spray để người vận hành quyết định |

## Cách các phần nối với nhau

Bạn chọn mục tiêu → recon thu dữ liệu → hunt kiểm tra → validate loại hướng chưa đủ → report viết từ bằng chứng. Hunt memory giữ bài học qua phiên; checkpoint đưa kết quả về người vận hành. Header auth nạp một lần có thể truyền xuống httpx/katana/ffuf/nuclei/dalfox theo thiết kế; helper kiểm tra phụ thuộc để bỏ phần tùy chọn khi thiếu, vẫn cần đọc log biết pha nào chưa chạy.

## Cấu trúc dự án

| Thư mục/tệp | Cách hiểu |
|---|---|
| skills/ | Các nhóm kiến thức/phương pháp, gồm quy trình, recon, nhóm lỗi, arsenal, triage, report, Web3/token, credential và reverse |
| commands/ | File mô tả các lệnh tác vụ |
| poirot/agents/ | Chín vai trò agent |
| poirot/tools/ | hunt.py, recon_engine.sh, vuln_scanner.sh, validate.py và scanner/helper |
| poirot/memory/ | Module lưu mẫu lỗi, nhật ký kiểm toán, lược đồ và luân chuyển dữ liệu |
| rules/ | Quy tắc kiểm thử/báo cáo |
| tests/ | Bộ kiểm thử hồi quy pytest |
| web3/ | Tài liệu học và thực hành audit hợp đồng |
| poirot/mcp/ | Server repo và tích hợp Burp/Caido/HackerOne |
| poirot/wordlists/ | Dữ liệu đường dẫn/tham số, nguồn tra cứu |
| scripts/ | Dork runner và điều phối full hunt |
| hooks/ | Hook theo mốc sự kiện của agent |
| docs/ | Kỹ thuật nâng cao, auth, payload, hợp đồng, tutorial, kế hoạch và khảo sát engine |
| poirot/engine.py | Giao diện dòng lệnh chạy độc lập |
| poirot/brain.py | Lớp nhiều provider LLM |
| poirot/agent.py | Vòng ReAct/LangGraph theo backend |
| CLAUDE.md/AGENTS.md/SKILL.md | Hướng dẫn môi trường agent và skill tổng hợp |
| LICENSE | Giấy phép |

Mã thực thi nằm trong `poirot/`; các thư mục hướng dẫn AI nằm ở gốc checkout poirot.

## Chi tiết cài phụ thuộc

Điều kiện ban đầu theo nguồn:

```bash
# Ví dụ trên macOS.
brew install go python3 jq

# Ví dụ Linux Ubuntu/Debian.
sudo apt install golang python3 jq
```

Các binary scanner:

```bash
bash poirot/tools/external_arsenal.sh  # Xem công cụ có sẵn; cài công cụ còn thiếu theo môi trường.
```

Command standalone:

```bash
python -m pip install -e .
poirot setup    # Chọn Ollama/Groq/DeepSeek/Claude/OpenAI theo hỗ trợ; nhận xét miễn phí/rẻ trong nguồn có thể thay đổi.
```

Để dùng hướng dẫn trong môi trường AI, mở checkout poirot và tích hợp các tệp `skills/`, `commands/` theo cấu hình của môi trường. Cài package Python không tự đăng ký skill hay command slash.

Chaos API key tùy chọn cho dữ liệu subdomain:

```bash
export CHAOS_API_KEY="your-key"
echo 'export CHAOS_API_KEY="your-key"' >> ~/.zshrc
```

## Bảy quy tắc chung

Đọc scope đầy đủ; kiểm chứng lỗi thật; loại hướng yếu sớm; không ra ngoài phạm vi; đổi hướng sau 5 phút không tiến triển; validate trước report; ưu tiên tác động. Các mốc thời gian là kỷ luật phiên, không thay cho việc xem kỹ bằng chứng.

<a id="contributing"></a>

