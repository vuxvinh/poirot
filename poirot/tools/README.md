# Công cụ Python và shell

Các script phối hợp thành pipeline scanner, nguồn gọi khoảng 50 công cụ. Phần tùy chọn kiểm tra binary ngoài đã cài chưa và thường in gợi ý/bỏ qua khi thiếu; vẫn cần đọc log vì lỗi cấu hình hay phụ thuộc cốt lõi có thể làm pha không chạy.

## Bắt đầu nhanh

```bash
python3 poirot/tools/hunt.py --target target.com          # Recon → lưu lead → quét → báo cáo.
python3 poirot/tools/lead_board.py ingest target.com      # Gọi sau mỗi lần /recon.
python3 poirot/tools/lead_board.py next target.com        # Lead chưa xử lý có ưu tiên cao nhất.
bash poirot/tools/external_arsenal.sh                     # Xem công cụ đã cài và còn thiếu.
```

Ví dụ comment “scan→report” trong nguồn là mô tả quy trình chung. Lệnh standalone có thể mới dừng ở quét/diễn giải; xác minh và tạo báo cáo đầy đủ có command riêng.

## Pipeline cốt lõi

| Tệp | Công dụng |
|:---|:---|
| hunt.py | Điều phối recon, nhập lead, EOL, scan và tùy chọn CVE/zero-day |
| recon_engine.sh | Subdomain, host sống, URL, nuclei, CI/CD |
| vuln_scanner.sh | XSS/SQLi/SSTI/SSRF/MFA/SAML |
| validate.py | 4 cửa xác minh, danh tính và yêu cầu PoC curl |
| scope_checker.py | So mục tiêu với quy tắc scope |
| lead_board.py | Sổ lead bền vững: ingest/show/next/touch/add |

## Recon và khám phá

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

## WAF, biến thể đầu vào

| Tệp | Công dụng |
|---|---|
| waf_encoder.py | Mã hóa nhiều lớp, --class sqli/xss/generic |
| waf_response_analyzer.py | Chấm phản hồi là chặn/challenge hay ứng dụng thật |
| multipart_mutator.py | Biến thể multipart để so parser |
| sneaky_bits.py | Mã hóa/giải mã chỉ dẫn bằng Unicode vô hình U+2062/U+2064 |

## Fuzzing và probe sâu

| Tệp | Công dụng |
|---|---|
| zero_day_fuzzer.py | Sinh trường hợp biên/logic; bắt buộc xác minh thủ công |
| hai_payload_builder.py | Thư viện payload VAPT và chỉ dẫn LLM |
| hai_probe.py | Nhận diện bề mặt Hai/Copilot HackerOne |
| hai_browser_recon.js | Helper recon Hai chạy phía trình duyệt |

## Hai phiên cho IDOR, xác thực, race

| Tệp | Công dụng |
|---|---|
| h1_idor_scanner.py | Token B với ID A trong GraphQL để đối chiếu chủ dữ liệu |
| h1_mutation_idor.py | Kiểm tra mutation có đặc quyền |
| h1_oauth_tester.py | Kiểm tra state/redirect_uri, 2FA, chiếm tài khoản trước đăng ký và Host trong liên kết đặt lại mật khẩu |
| h1_race.py | Double-spend, bộ đếm 2FA và hành động song song |
| h1_run.sh | Gọi thuận tiện cả bộ hai phiên |
| zendesk_idor_test.py | IDOR/kiểm soát quyền qua ranh giới tổ chức Zendesk |

## Web3

`token_scanner.py` rà dấu hiệu rủi ro token EVM/Solana/Anchor. Kết quả regex cần đọc mã/trạng thái on-chain để xác minh.

## Thông tin và lập kế hoạch

| Tệp | Công dụng |
|---|---|
| intel_engine.py | CVE/disclosure với ngữ cảnh memory |
| learn.py | Học từ báo cáo công khai, NVD, GHSA khi cần |
| mindmap.py | Mind map Mermaid/checklist ưu tiên theo công nghệ |
| dashboard.py | Tiến độ recon/hunt trong terminal ANSI |
| banner.py / banner.sh | Logo/banner CLI dùng chung |

## Bộ nhớ và phiên

| Tệp | Công dụng |
|---|---|
| memory_gc.py | Xem/rotate JSONL, mặc định 10 MB và 3 backup |
| auth_session.py | Quản lý header từ cookie/bearer/auth-file |
| credential_store.py | Kho credential mã hóa hoặc dựa trên .env tùy cấu hình |
| _auth_helper.sh | Đưa POIROT_AUTH_* vào tiến trình curl/httpx con |

## Credential attack, cài bật riêng

`--with-credential-attack` cài nhóm tùy chọn:

| Tệp | Công dụng |
|---|---|
| wordlist_engine.sh | Từ website và biến thể hashcat |
| osint_employees.sh | Email/tên/username qua theHarvester/username-anarchy |
| breach_checker.py | Thống kê Pwned Passwords qua k-anonymity |
| spray_orchestrator.sh | Spray theo vòng, xác nhận hostname/cảnh báo khóa/audit |
| _spray_http_form.py | Worker form, do orchestrator gọi |
| _spray_oauth.py | Tiến trình gửi yêu cầu OAuth theo luồng password grant |

## Độ tin cậy đầu ra

`[CONFIRMED]` nghĩa phép thử có PoC theo điều kiện công cụ; vẫn đọc dữ liệu/tác động. `[POSSIBLE]` là tín hiệu cần xác minh. `[INFORMATIONAL]` là dữ liệu banner/phiên bản/config, không tự là lỗ hổng.

## Sau recon

```bash
python3 poirot/tools/lead_board.py ingest target.com
python3 poirot/tools/lead_board.py show target.com
python3 poirot/tools/lead_board.py next target.com
# Sau đó định tuyến, ví dụ GraphQL → hunt-graphql trong /skills/graphql-audit.
```

hunt.py tự ingest lead và kiểm tra EOL sau recon trừ khi --skip-leads. Sổ lead giữ những hướng chưa xử lý để lần sau có thể tiếp tục.
