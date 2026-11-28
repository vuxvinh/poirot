# poirot — quy ước dự án

- Tên dự án: poirot; lệnh chính: `poirot` hoặc `python -m poirot`.
- Cài chính checkout này bằng `python -m pip install -e .`; xem `docs/SETUP.md`.
- Toàn bộ mã thực thi nằm trong package `poirot/`; CLI, tool MCP và biến môi trường dùng tiền tố poirot/POIROT.
- Tài liệu tham khảo nằm ở `docs/reference/`; quy trình cài hiện tại nằm ở README gốc.
- Hướng dẫn cài đặt phải dùng mã trong checkout này hoặc repo poirot của người dùng.
- Sau khi sửa tên hiển thị hoặc hướng dẫn, chạy `python scripts/check_branding.py`; build lại wheel rồi chạy lại để kiểm tra cả bản đóng gói.

# Hướng dẫn plugin cho nhiều môi trường agent

Repo là toolkit bug bounty dùng được từ Claude Code, OpenCode, Pi Agent, môi trường hỗ trợ Agent Skills kiểu Codex và thư mục dùng chung .agents/skills. Các quy tắc vận hành bên dưới nói về việc kiểm thử mục tiêu; bản dịch không tự cấp quyền chạy thử trên hệ thống nào.

## Skill: kiến thức và phương pháp

Skill là tài liệu hướng dẫn agent cách hiểu vấn đề, chọn phép thử và đánh giá bằng chứng.

| Skill | Vai trò |
|---|---|
| `skills/bug-bounty/` | Quy trình từ recon tới báo cáo; checklist nhóm lỗi, AI và cách nối chuỗi. |
| `skills/bb-methodology/` | Cách đặt giả thuyết, năm giai đoạn có thể quay lại, chọn công cụ và quản lý phiên. |
| `skills/web2-recon/` | Tìm tên miền con, host sống, URL, công nghệ và tín hiệu nuclei. |
| `skills/web2-vuln-classes/` | Nguyên nhân, ví dụ và điều kiện xác nhận các nhóm Web2; bảng biến thể SSRF/redirect/upload/AI. |
| `skills/security-arsenal/` | Payload, cách đối chiếu bộ lọc, gf, wordlist và tiêu chí đủ báo cáo. |
| `skills/web3-audit/` | Mười nhóm hợp đồng, lựa chọn mục tiêu và mẫu test PoC Foundry. |
| `skills/meme-coin-audit/` | Hidden mint, authority, honeypot, phí, bonding curve và LP của token. |
| `skills/report-writing/` | Báo cáo bốn nền tảng, tác động/CVSS, request tái hiện và văn phong dễ đọc. |
| `skills/triage-validation/` | Bộ bảy câu hỏi, bốn cửa xác minh, trường hợp loại hoặc phải chứng minh chuỗi. |
| `skills/credential-attack/` | Phương pháp bốn giai đoạn, chọn mode, rủi ro lockout và phạm vi cho phép password spray. |
| `skills/client-reverse/` | Hiểu ký request/token anti-bot từ request thật, cô lập dữ liệu ký, hook fetch/XHR và giải rối mã. |
| `skills/mobile-pentest/` | Quan sát lưu lượng trước, dịch ngược APK/IPA, endpoint/secret, deeplink/activity, WebView và pinning. |
| `skills/cicd-security/` | Expression/argument injection GitHub Actions, secret, runner tự quản, OIDC và chuỗi cung ứng. |
| `skills/graphql-audit/` | Schema/field suggestion, batch/alias, quyền đối tượng/field, injection và giới hạn độ sâu/tải. |
| `skills/argus/` | Bộ scanner CORS, CRLF/Host, NoSQL, JWT, OOB và tình huống red-team LLM. |
| `skills/mcp-server-audit/` | Mô tả tool độc hại, tham số tới sink path/lệnh/HTTP/SQL, duyệt hành động, secret ở kết quả và transport. |
| `skills/cloud-pentest/` | Sau khi có quyền được cấp: IAM, nâng quyền, metadata, STS/impersonation, storage, secret và bằng chứng tác động. |
| `skills/llm-redteam/` | Prompt injection, chỉ dẫn gián tiếp, rò dữ liệu, công cụ mã và các nhóm agent theo quy ước repo. |
| `skills/agentic-app-audit/` | Kiểm tra sản phẩm agent đang chạy: quyền tool, memory chéo tài khoản, confused deputy và xác nhận hành động. |

## Command: điểm gọi tác vụ

Command nối yêu cầu ngắn của người dùng với playbook và script. Một số tên có thể dành riêng cho môi trường agent; dùng **/pickup** để tiếp tục phiên thay cho /resume. Nguồn cũ ghi 33 command; dưới đây tra theo bộ file hiện có, giữ mô tả đã dịch chi tiết trong commands/.

| Lệnh | Cách hiểu và cú pháp |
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

## Chín agent chuyên trách

Mỗi agent có một vai trò trong pipeline; quyền tool và model được mô tả trong tệp của nó.

| Agent | Chuyên trách |
|---|---|
| `recon-agent` | Chuyên thu thập subdomain, host sống, URL và dấu hiệu công nghệ bằng Chaos, subfinder, assetfinder, dnsx, httpx, katana, waybackurls, gau, nuclei. Dùng khi bắt đầu với domain mới. |
| `recon-ranker` | Đọc recon và hunt memory để xếp endpoint cần thử trước theo IDOR/API, công nghệ, thay đổi mới, báo cáo cũ và tín hiệu scanner. Dùng sau recon. |
| `report-writer` | Viết báo cáo HackerOne/Bugcrowd/Intigriti/Immunefi sau khi finding đã qua xác minh. Mở đầu bằng tác động, dùng dữ liệu thật, giọng dễ đọc và CVSS 4.0 theo điều kiện thực tế. |
| `validator` | Sàng lọc finding bằng 7 câu hỏi và 4 cửa kiểm tra trước báo cáo. Trả PASS, KILL, DOWNGRADE hoặc CHAIN REQUIRED với bằng chứng/lý do và bước tiếp. |
| `web3-auditor` | Rà hợp đồng theo mười nhóm lỗi, bắt đầu bằng giá trị mục tiêu và phạm vi. Tập trung kế toán lệch trạng thái, quyền, đường xử lý thiếu, biên, oracle, vault, gọi lại, chữ ký và nâng cấp; xác nhận bằng Foundry. |
| `chain-builder` | Từ lỗi A đã xác nhận, đề xuất và kiểm chứng B/C để nối tác động: IDOR/quyền, SSRF/cloud, XSS/ATO, OAuth, bundle/secret và AI. Dùng khi cần chuỗi để chứng minh tác động. |
| `autopilot` | Agent điều phối scope→recon→xếp ưu tiên→hunt→validate→bản nháp report, dừng tại checkpoint paranoid/normal/yolo. Dùng scope checker và audit để kiểm soát quá trình. Dành cho phiên bao phủ có hệ thống. |
| `token-auditor` | Rà nhanh token/meme coin EVM và Solana theo tám nhóm rủi ro rug pull; dùng token_scanner.py và đọc mã/trạng thái để xác minh hidden mint, honeypot, phí, LP, curve, authority, renounce và MEV. |
| `credential-hunter` | Điều phối ba bước chuẩn bị wordlist, OSINT và thống kê HIBP, rồi dừng để trình gói quyết định trước password spray. Không tự gọi spray, kể cả dry-run; giữ đầu ra và số liệu từng bước. |

## Quy tắc chung

`rules/hunting.md` đặt kỷ luật kiểm thử/phạm vi và cách sàng lọc manh mối. `rules/reporting.md` quy định báo cáo phải dựa vào bằng chứng, có request và tác động rõ. Các số “17 quy tắc” trong nguồn thuộc phiên bản cũ; đọc nội dung thực tế của tệp.

## Công cụ thực thi

Các script Python/shell nằm trong `poirot/tools/`. Command là hướng dẫn gọi; scanner/tool mới thực hiện tác vụ và tạo artifact. Dùng danh mục sau để biết công cụ nào làm bước nào:

### Pipeline cốt lõi

| Tệp | Công dụng |
|:---|:---|
| hunt.py | Điều phối recon, nhập lead, EOL, scan và tùy chọn CVE/zero-day |
| recon_engine.sh | Subdomain, host sống, URL, nuclei, CI/CD |
| vuln_scanner.sh | XSS/SQLi/SSTI/SSRF/MFA/SAML |
| validate.py | 4 cửa xác minh, danh tính và yêu cầu PoC curl |
| scope_checker.py | So mục tiêu với quy tắc scope |
| lead_board.py | Sổ lead bền vững: ingest/show/next/touch/add |

### Recon và khám phá

| Tệp | Công dụng |
|---|---|
| scope_aggregator.sh | Lấy scope nhiều nền tảng bằng bbscope/dump công khai |
| recon_adapter.py | Chuẩn hóa layout recon lồng/phẳng |
| param_discovery.sh | Tham số ẩn qua Arjun/x8 |
| cloud_recon.sh | S3Scanner/cloud_enum/CloudFail |
| takeover_scanner.sh | Ứng viên takeover qua dnsReaper/subjack |
| cve_scan.sh | CVE high/critical nuclei, thêm log4j-scan nếu có |
| bypass_403.sh | Ma trận header/method/path, phân biệt trang chặn trả 200 |
| secrets_hunter.sh | Trufflehog/noseyparker/gitleaks trên FS/Git/JS/GitHub org |
| cicd_scanner.sh | Sisakulint, gồm remote scan workflow |
| graphql_audit.sh | Bảy pha: schema, batch, IDOR, injection, alias và kiểm tra liên quan |
| eol_check.py | Đối chiếu công nghệ/phiên bản với vòng đời từ endoflife.date |
| external_arsenal.sh | Danh mục binary và helper _have <tool> |
| target_selector.py | Xếp chương trình HackerOne công khai theo tiêu chí ưu tiên |

### WAF, biến thể đầu vào

| Tệp | Công dụng |
|---|---|
| waf_encoder.py | Mã hóa nhiều lớp, --class sqli/xss/generic |
| waf_response_analyzer.py | Chấm phản hồi là chặn/challenge hay ứng dụng thật |
| multipart_mutator.py | Biến thể multipart để so parser |
| sneaky_bits.py | Mã hóa/giải mã chỉ dẫn bằng Unicode vô hình U+2062/U+2064 |

### Fuzzing và probe sâu

| Tệp | Công dụng |
|---|---|
| zero_day_fuzzer.py | Sinh trường hợp biên/logic; bắt buộc xác minh thủ công |
| hai_payload_builder.py | Thư viện payload VAPT và chỉ dẫn LLM |
| hai_probe.py | Nhận diện bề mặt Hai/Copilot HackerOne |
| hai_browser_recon.js | Helper recon Hai chạy phía trình duyệt |

### Hai phiên cho IDOR, xác thực, race

| Tệp | Công dụng |
|---|---|
| h1_idor_scanner.py | Token B với ID A trong GraphQL để đối chiếu chủ dữ liệu |
| h1_mutation_idor.py | Kiểm tra mutation có đặc quyền |
| h1_oauth_tester.py | Kiểm tra state/redirect_uri, 2FA, chiếm tài khoản trước đăng ký và Host trong liên kết đặt lại mật khẩu |
| h1_race.py | Double-spend, bộ đếm 2FA và hành động song song |
| h1_run.sh | Gọi thuận tiện cả bộ hai phiên |
| zendesk_idor_test.py | IDOR/kiểm soát quyền qua ranh giới tổ chức Zendesk |

### Web3

`token_scanner.py` rà dấu hiệu rủi ro token EVM/Solana/Anchor. Kết quả regex cần đọc mã/trạng thái on-chain để xác minh.

### Thông tin và lập kế hoạch

| Tệp | Công dụng |
|---|---|
| intel_engine.py | CVE/disclosure với ngữ cảnh memory |
| learn.py | Học từ báo cáo công khai, NVD, GHSA khi cần |
| mindmap.py | Mind map Mermaid/checklist ưu tiên theo công nghệ |
| dashboard.py | Tiến độ recon/hunt trong terminal ANSI |
| banner.py / banner.sh | Logo/banner CLI dùng chung |

### Bộ nhớ và phiên

| Tệp | Công dụng |
|---|---|
| memory_gc.py | Xem/rotate JSONL, mặc định 10 MB và 3 backup |
| auth_session.py | Quản lý header từ cookie/bearer/auth-file |
| credential_store.py | Kho credential mã hóa hoặc dựa trên .env tùy cấu hình |
| _auth_helper.sh | Đưa POIROT_AUTH_* vào tiến trình curl/httpx con |

### Credential attack, cài bật riêng

`--with-credential-attack` cài nhóm tùy chọn:

| Tệp | Công dụng |
|---|---|
| wordlist_engine.sh | Từ website và biến thể hashcat |
| osint_employees.sh | Email/tên/username qua theHarvester/username-anarchy |
| breach_checker.py | Thống kê Pwned Passwords qua k-anonymity |
| spray_orchestrator.sh | Spray theo vòng, xác nhận hostname/cảnh báo khóa/audit |
| _spray_http_form.py | Worker form, do orchestrator gọi |
| _spray_oauth.py | Tiến trình gửi yêu cầu OAuth theo luồng password grant |



### Bốn thành phần mới cần phân biệt

- `poc_bundler.py` tạo gói request.http, response.http, repro.sh, evidence.har, ảnh tùy chọn, evidence.md và bundle.json dưới findings/<target>-<class>/evidence/<id>/. Capture dùng safe_http, from-request đọc tệp; che secret mặc định và dùng biến môi trường trong curl; method đổi trạng thái cần --confirm-unsafe; giữ SHA-256 body.
- `hunt_dashboard.py` là web view serve/export, đọc leads/recon/findings/reports/gallery/memory; mặc định loopback, escape nội dung, giới hạn file trong repo. Khác dashboard.py là tiến độ ANSI trong terminal.
- `verifier.py` lấy lại response qua safe_http cùng kiểm tra host ban đầu, tìm marker ở header/body; chỉ PROVEN khi dấu có cả ở bản gốc và bản mới. REFUTED/UNPROVEN/INCONCLUSIVE không reportable; verification.json lưu hash/status mới; check/sweep và --require-proof phục vụ gate; không chạy lại method đổi trạng thái khi thiếu --confirm-unsafe; secret chỉ đọc từ env. Marker phải thực sự chứng minh tác động, không chỉ banner hoặc dữ liệu người thử tự đưa vào.
- `oracle.py` học từ journal bằng Naive Bayes làm trơn/log-odds, trộn prior rồi giảm ảnh hưởng prior khi có dữ liệu. Train/eval/rank/score giải thích từng đặc trưng, leave-one-out so baseline, không tự sửa lead board. Kết quả là ưu tiên dự đoán, không phải xác nhận lỗi hay tiền thưởng.

### Lead board và vòng đời công nghệ

`lead_board.py` lưu `memory/leads/<target>.jsonl`, nhập hơn 30 loại tín hiệu theo nguồn (IDOR/SSRF/GraphQL/OAuth/SAML/LLM/source/công nghệ/nuclei), chuyển tới skill phù hợp. `show` ưu tiên mục chưa xử lý, nhắc HIGH cũ; `next` chọn một lead; `touch` cập nhật investigating/killed/reported; ingest lại giữ trạng thái. `eol_check.py` bổ sung vòng đời công nghệ từ endoflife.date. hunt.py tự gọi sau recon trừ --skip-leads; --graphql/--cve-hunt bật lượt chuyên biệt.

## Nguồn tra cứu bên ngoài

`poirot/wordlists/REFERENCES.md` chỉ tới SecLists, OneListForAll, fuzz4bounty, PayloadsAllTheThings. `skills/security-arsenal/REFERENCES.md` gom phương pháp, writeup, dork, xác minh key và tài nguyên AI. `METHODOLOGY_CHEATSHEET.md` là bảng nhanh theo nhóm lỗi từ HowToHunt/HolyTips/AllAboutBugBounty/KingOfBugBountyTips. Tên/path nguồn cũ wordlists/ ở gốc có thể tương ứng poirot/wordlists/ trong bố trí hiện tại.

## MCP và bộ nhớ

Burp/Caido đưa traffic proxy cho agent; HackerOne helper đọc Hacktivity/thống kê/chính sách công khai; poirot-mcp đưa engine hiện có ra MCP. Các đường chi tiết ở poirot/mcp/ và docs/mcp.md.

Trong poirot/memory/, pattern_db.py học mẫu qua target, audit_log.py có audit/rate limiter/circuit breaker, rotation.py luân chuyển JSONL 10 MB giữ 3 backup và schemas.py kiểm tra dữ liệu. Lead board có gốc riêng memory/leads/. Đặt đường memory nhất quán để không nhầm giữa các thư mục làm việc.

## Sáu quy tắc trọng tâm của nguồn

1. Đọc đầy đủ scope trước khi thử tài nguyên.
2. Xác nhận khả năng khai thác và tác động thật, không chỉ lý thuyết.
3. Dùng bảy câu hỏi trước khi viết báo cáo.
4. Loại hướng yếu sớm; N/A làm giảm tỷ lệ hợp lệ.
5. Sau khoảng năm phút không có manh mối mới, ghi lại rồi chuyển hướng.
6. Giữ sổ lead: ingest/show sau recon, chuyển mỗi tín hiệu sang skill, touch trạng thái khi bắt đầu/loại/báo cáo. Tập trung một lead trong khi sổ giữ phần còn lại; đưa HIGH bị bỏ lâu trở lại danh sách cần xem.


## Bắt đầu

```bash
Codex
# /recon target.com
# /hunt target.com
# /validate: chạy sau khi có phát hiện cần xác minh.
# /report: dùng sau khi đã qua các bước xác minh.
```

## Dùng hướng dẫn agent trong poirot

Đọc trực tiếp các tệp trong `skills/`, `commands/` và `poirot/agents/` khi làm việc trong checkout này. Các lệnh slash cần được môi trường agent tích hợp riêng. Bản này không có `install.sh`; không suy diễn rằng một lệnh slash đã tự được đăng ký sau khi cài package Python.
