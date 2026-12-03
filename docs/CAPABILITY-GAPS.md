<a id="capability-gaps"></a>

# Những chức năng còn thiếu

> **Cập nhật ngày 19/06/2026:** Sáu hạng mục trong lần khảo sát này đã được bổ sung đủ **công cụ + lệnh gọi + kiểm thử**: CORS (`/cors`), CRLF/host header (`/crlf`), NoSQL injection (`/nosqli`), JWT (`/jwt-scan`), xác nhận lỗi qua kênh ngoài (`/oob`, dùng `interactsh-client`) và chạy bộ tình huống kiểm thử LLM (`/llm-redteam`). Những mục đã có được đánh dấu **✅ ĐÃ BỔ SUNG** bên dưới.

Tài liệu này ghi lại lần đối chiếu giữa **kiến thức được mô tả** và **công cụ thực sự chạy được** vào ngày 19/06/2026. Nhận xét chính là: repo có nhiều hướng dẫn kỹ thuật, nhưng còn thiếu khả năng tự kiểm chứng lỗi. Một kỹ thuật có mặt trong `skills/*/SKILL.md` không có nghĩa là hệ thống đã có scanner cho kỹ thuật đó. Tương tự, công cụ xuất hiện trong `poirot/tools/external_arsenal.sh` có thể mới chỉ được đăng ký để cài đặt, chưa được nối vào quy trình săn lỗi.

Các nhãn trong tài liệu có nghĩa như sau:

- **[chưa hỗ trợ]**: chưa có cả hướng dẫn lẫn công cụ.
- **[chỉ có tài liệu]**: đã giải thích cách làm, nhưng chưa có chức năng tự động thực hiện.
- **[đã đăng ký, chưa tích hợp]**: công cụ đã có trong danh sách cài sẵn/có thể cài của `external_arsenal.sh`, nhưng chưa có thành phần điều phối gọi nó. Đây thường là những việc có thể bổ sung nhanh nhất.

Các trạng thái và giới hạn bên dưới thuộc thời điểm khảo sát; chúng không thay cho việc kiểm tra phiên bản mã nguồn đang dùng. Bảng [tận dụng công cụ đã có](#divert-to-preloaded-tools) ở cuối tài liệu giúp chọn việc nên tích hợp trước.

<a id="web2--web-app"></a>

## Web2 và ứng dụng web

**Phần đã tương đối đầy đủ:** hướng dẫn 24 nhóm lỗi cùng bảng cách vượt cơ chế bảo vệ, gồm IDOR, XSS, SSRF, SQLi, OAuth/OIDC, tải tệp, race condition, lỗi nghiệp vụ, SSTI, HTTP smuggling, cache poisoning, MFA/SAML, LFI dẫn tới RCE và deserialization. Các scanner đang chạy được gồm XSS/SQLi/SSTI/MFA/SAML trong `vuln_scanner.sh`, IDOR trong `h1_idor_scanner.py` và bộ kiểm tra mutation IDOR, race trong `h1_race.py`, OAuth trong `h1_oauth_tester.py`.

**Phần còn thiếu hoặc mới được bổ sung:**

- **CORS cấu hình sai — ✅ ĐÃ BỔ SUNG:** `/cors`, `poirot/tools/cors_scanner.py`. Trước đây mới có tài liệu; thiếu bộ kiểm tra phản chiếu Origin vào ACAO, Origin `null` và cấu hình wildcard đi kèm credentials.
- **NoSQL injection — ✅ ĐÃ BỔ SUNG:** `/nosqli`, `poirot/tools/nosqli_scanner.py`. Kiểm tra vượt đăng nhập bằng toán tử `$ne`/`$gt`/`$regex`, chèn truy vấn qua cú pháp dấu ngoặc và lỗi blind dùng thời gian ở `$where`. Bộ SQLi trước đó chỉ xử lý cơ sở dữ liệu SQL.
- **Tấn công JWT — ✅ ĐÃ BỔ SUNG:** `/jwt-scan`, `poirot/tools/jwt_scanner.py`. Có giả mạo `alg:none`, nhầm lẫn RS256→HS256, dò secret HS256 và phân tích claim tĩnh. Trước đây chỉ có hướng dẫn, còn `jwt_tool` đã đăng ký nhưng chưa tích hợp.
- **CSRF:** [chỉ có tài liệu]. Chưa có bộ tạo PoC hoặc phân tích SameSite/độ khó đoán của token; chủ yếu được nhắc trong OAuth state và bước sàng lọc lỗi.
- **XXE:** [chỉ có tài liệu]. Chưa có bộ thử XML/DOCTYPE chuyên dụng; đặc biệt thiếu đường xác nhận/lấy dữ liệu qua kênh ngoài.
- **CRLF, HTTP response splitting và host-header injection — ✅ ĐÃ BỔ SUNG:** `/crlf`, `poirot/tools/crlf_scanner.py`. Trước đây mới có tài liệu.
- **Prototype pollution:** fuzzer mới kiểm tra một phần; chưa có bộ phát hiện riêng cho phía máy chủ hoặc chuỗi khai thác qua mã phía trình duyệt.
- **WebSocket:** [chỉ có tài liệu], gồm chiếm phiên WebSocket từ website khác và kiểm tra quyền trên từng thông điệp.
- **HTTP parameter pollution, client-side path traversal và PostMessage:** có ví dụ hướng dẫn, chưa có quy trình tự động tương ứng.
- **Kiểm thử bằng trình duyệt không giao diện — ⚠️ MỚI CÓ MỘT PHẦN:** `/domxss` và `poirot/tools/dom_xss_harness.py` dùng Chromium qua Playwright, đưa chuỗi đánh dấu vào tham số query/fragment, chỉ gắn `[CONFIRMED]` khi trình duyệt thực sự thực thi payload. Prototype pollution phía trình duyệt và PostMessage vẫn cần bộ thử riêng trên nền này. Trước đây mục này chưa được hỗ trợ.

<a id="llm--ai"></a>

## LLM và AI

**Đây là một trong những mảng mạnh của tài liệu:** chuỗi prompt injection, IDOR trong chatbot, lấy dữ liệu qua Markdown/ASCII smuggling, chỉ dẫn độc hại gián tiếp, làm lộ system prompt, đầu độc MCP/RAG và các nhóm OWASP ASI01–ASI10. Công cụ tạo/thử payload gồm `hai_probe.py` và `hai_payload_builder.py`.

**Những khoảng trống:**

- **Bộ chạy red-team/jailbreak tự động — ✅ ĐÃ BỔ SUNG:** `/llm-redteam`, `poirot/tools/llm_redteam.py`. Bộ tình huống chia theo prompt injection, jailbreak, lộ system prompt, lấy dữ liệu, injection gián tiếp và vượt rào bảo vệ; nhận diện kết quả bằng token đánh dấu. Tích hợp thêm garak/PyRIT vẫn có thể mở rộng độ sâu.
- **Injection đa phương thức:** [chưa hỗ trợ]. Hiện chủ yếu là text/Markdown; chưa kiểm tra chỉ dẫn ẩn trong ảnh hoặc tấn công mô hình thị giác.
- **Trích xuất mô hình/dữ liệu huấn luyện, suy ngược embedding, suy đoán một mẫu có thuộc tập huấn luyện hay không:** [chưa hỗ trợ].
- **Làm cạn chi phí token (denial-of-wallet):** [chưa hỗ trợ].
- **Xử lý đầu ra LLM không an toàn:** [chỉ có tài liệu]. Đã có trường hợp lấy dữ liệu qua Markdown, nhưng chưa có bộ kiểm tra tổng quát theo luồng “đầu ra LLM → nơi thực thi nhạy cảm”, chẳng hạn HTML, câu SQL hoặc yêu cầu HTTP.
- **Bộ tình huống vượt bộ lọc/rào bảo vệ và jailbreak nhiều lượt, tăng dần mức độ yêu cầu:** [chỉ có tài liệu], chưa tự động hóa đầy đủ.

<a id="agent--autonomous-hunter-runtime"></a>

## Bộ chạy agent tự động

**Phần đã có:** vòng lặp ReAct; chế độ tự chạy với cơ chế ngắt khi lỗi liên tiếp, giới hạn tốc độ và `SafeMethodPolicy`; kiểm tra phạm vi bằng `scope_checker.py`; nhật ký kiểm toán; cơ sở dữ liệu kỹ thuật đã hiệu quả và lớp AI nhiều nhà cung cấp. Phần mô tả này gọi lớp AI là “12-provider”; số lượng cụ thể cần đối chiếu phiên bản đang dùng.

**Những khoảng trống:**

- **Xác nhận lỗi blind qua kênh ngoài — ✅ ĐÃ BỔ SUNG:** `/oob`, `poirot/tools/oob_listener.py`. Công cụ bọc `interactsh-client`, tạo payload riêng cho từng điểm chèn để thử blind SSRF/XXE/SQLi/RCE/Log4Shell, rồi ghép callback DNS/HTTP/SMTP với payload đã gửi. Trước đây đây là một trong những thiếu sót có tác động lớn nhất.
- Chưa điều khiển được active scan của Burp/Caido hoặc lấy kết quả active scan; MCP client hiện chủ yếu hỗ trợ lưu lượng qua proxy.
- Chưa có tự động hóa trình duyệt bên trong `agent.py`.
- Vòng săn lỗi còn chạy tuần tự, chưa đồng thời trên nhiều host.
- Chưa tự thu ảnh chụp, HAR hoặc video để làm bằng chứng báo cáo.
- Chưa có cơ chế chạy lại finding cũ để xác nhận lỗi còn tồn tại hay đã được sửa.

<a id="web3--smart-contracts"></a>

## Web3 và hợp đồng thông minh

**Phần đã có:** 10 nhóm lỗi EVM, Solana SPL, meme coin, DEX/LP và mẫu PoC Foundry.

**Những khoảng trống:**

- **Chưa tích hợp bộ phân tích tĩnh/fuzzer:** Slither, Aderyn, Echidna, Medusa, Halmos và Mythril chưa được đăng ký trong `external_arsenal.sh`, cũng chưa có quy trình gọi chúng. Việc audit vẫn dựa vào tìm mã và tự xây PoC. [chưa hỗ trợ]
- **Ngoài EVM và Solana:** chưa có Move (Aptos/Sui), Cairo (Starknet), Vyper, CosmWasm/Cosmos. [chưa hỗ trợ]
- **Bridge/cross-chain:** mới nhắc sơ qua, chưa có nhóm kiểm tra riêng. [chỉ có tài liệu]
- **Governance, timelock và tấn công DAO:** chưa có nhóm riêng; MEV mới có ghi chú sandwich trong tài liệu meme coin. [chỉ có tài liệu]

<a id="mobile"></a>

## Ứng dụng di động

**Phần đã có, chủ yếu cho Android:** đưa lưu lượng ứng dụng qua proxy; dịch ngược APK để tìm secret/endpoint; kiểm tra deeplink, exported activity và WebView bridge; vượt SSL pinning; khôi phục cách ký request của OkHttp.

**Những khoảng trống:**

- iOS được hướng dẫn ít hơn Android: chưa có script Frida/objection cho iOS hay tự trích xuất keychain. `objection` thuộc nhóm [đã đăng ký, chưa tích hợp].
- Chưa tự chạy MobSF: `mobsf`, `apkleaks`, `jadx` thuộc nhóm [đã đăng ký, chưa tích hợp]; dịch ngược và tìm chuỗi vẫn làm thủ công.
- Chưa có hướng dẫn riêng cho Flutter/React Native, như RN bundle hoặc Reflutter. [chưa hỗ trợ]
- Vượt xác thực cục bộ/sinh trắc học và phát hiện root/jailbreak mới ở mức tài liệu. [chỉ có tài liệu]

<a id="recon--attack-surface"></a>

## Trinh sát và lập danh sách bề mặt tấn công

**Phần đã có:** quy trình subfinder/chaos/httpx/katana/gau/nuclei, trinh sát cloud, subdomain takeover, tìm secret/tham số, vượt 403 và rà CVE.

**Những khoảng trống:**

- **Quét cổng/dịch vụ — ✅ ĐÃ BỔ SUNG:** `/portscan`, `poirot/tools/port_scanner.py` dùng `naabu`, có `smap` làm phương án thụ động dự phòng. Kết quả chỉ ra Redis, Docker API, cơ sở dữ liệu lộ ra ngoài, RDP, SMB và các dịch vụ mà quy trình HTTP không nhìn thấy. Trước đây công cụ đã đăng ký nhưng chưa tích hợp.
- **Sàng lọc bằng hình ảnh — ✅ ĐÃ BỔ SUNG:** `/screenshot`, `poirot/tools/visual_triage.py` chụp host đang hoạt động bằng `eyewitness`/`aquatone`/`httpx -screenshot`, tạo trang HTML xem ảnh độc lập; ảnh cũng có thể dùng làm bằng chứng. Trước đây công cụ đã đăng ký nhưng chưa tích hợp.
- Chưa tìm tài sản bằng Shodan/Censys/favicon hash, hoặc mở rộng từ ASN/CIDR sang dải IP. [chưa hỗ trợ]
- JavaScript mới được tìm secret; chưa có quy trình trích source map/giải rối mã. `linkfinder` đã đăng ký nhưng chưa tích hợp để lấy endpoint từ JS.

<a id="cross-cutting--others"></a>

## Những chức năng dùng chung và phạm vi khác

- **Phân tích mã nguồn tĩnh (SAST) — ✅ ĐÃ BỔ SUNG:** `/sast`, `poirot/tools/sast_scan.py` chạy bộ quy tắc bảo mật `semgrep` trên JS/mã nguồn đã thu thập, đưa kết quả về mức độ nghiêm trọng và mức tin cậy `POSSIBLE` của toolkit. Kết quả vẫn là manh mối cần xác minh. Trước đây công cụ đã đăng ký nhưng chưa tích hợp; CodeQL có thể bổ sung độ sâu.
- **Kiểm thử từ đặc tả API:** recon đọc được OpenAPI/Postman nhưng chưa tự sinh kiểm tra IDOR/quyền truy cập từ đặc tả. [chưa hỗ trợ]
- **Ứng dụng desktop/thick client, binary Electron, IoT/firmware và đi qua một máy để tiếp cận mạng nội bộ:** chưa có khả năng tương ứng. Đây có thể là giới hạn phạm vi chủ đích; cần xác nhận và ghi rõ.

<a id="divert-to-preloaded-tools"></a>

## Tận dụng những công cụ đã có

Bảng này giữ lại các đề xuất tích hợp của lần khảo sát. Một số đã hoàn tất như phần cập nhật ở đầu tài liệu. Các công cụ đều đã đăng ký trong `poirot/tools/external_arsenal.sh`: công việc chính là viết phần điều phối và lệnh gọi, thay vì đưa thêm một phụ thuộc mới vào dự án.

| Khoảng trống | Công cụ có sẵn/đã đăng ký | Phần cần tích hợp |
|---|---|---|
| Blind SSRF/XXE/SQLi/RCE xác nhận qua callback | `interactsh-client` | Khởi chạy client, chèn địa chỉ callback, ghép tín hiệu nhận được với từng phép thử |
| Quét cổng/dịch vụ | `naabu`, `smap`, `dnsx` | Thêm bước vào `recon_engine.sh`, đưa dịch vụ ngoài HTTP vào danh sách cần kiểm tra |
| SAST | `semgrep` | Chạy `poirot/tools/sast_scan.py` trên JS/mã nguồn, chuyển các mẫu tìm kiếm trong skill thành bộ quy tắc |
| Xem ảnh để sàng lọc và thu bằng chứng PoC | `eyewitness`, `aquatone` | Thêm bước chụp ảnh trong recon và dùng lại kết quả cho báo cáo |
| Phân tích tĩnh ứng dụng di động | `mobsf`, `apkleaks`, `jadx` | Tích hợp lượt quét tự động cho ứng dụng di động |
| Kiểm tra ứng dụng đang chạy, gồm iOS | `objection` | Viết kịch bản vượt pinning và hook method |
| DOM/reflected XSS, hỗ trợ một phần | `dalfox`, `xsstrike` | Nối vào bước XSS trong `vuln_scanner.sh`; DOM XSS vẫn cần trình duyệt để xác nhận |
| JWT | `jwt_tool` | Thêm kiểm tra none/nhầm thuật toán/dò secret vào quy trình xác thực |
| Lỗi tải tệp | `fuxploider` | Tích hợp vào lệnh kiểm tra upload |
| Nhận diện/vượt WAF | `whatwaf`, `unwaf`, `byp4xx` | Mở rộng phần đã có trong `bypass_403.sh`, nhận diện WAF trước khi chọn phép thử |

**Những hướng đề xuất cần thêm phụ thuộc ở thời điểm khảo sát:**

- **Playwright/Selenium:** điều khiển trình duyệt để kiểm tra DOM XSS, mã phía client, PostMessage và các luồng AI đa phương thức. Đã có phần triển khai DOM XSS như ghi chú ở trên.
- **garak/PyRIT:** mở rộng bộ tình huống red-team cho LLM.
- **Slither, Aderyn, Echidna, Medusa, Halmos:** phân tích tĩnh/fuzz Web3; lúc khảo sát chưa công cụ nào trong nhóm này được đăng ký.
- **CORS/CSRF/XXE/CRLF:** đề xuất ban đầu là scanner nhỏ chuyên dụng, kiểu `corsy`, hoặc template nuclei. CORS và CRLF đã được bổ sung theo cập nhật đầu tài liệu.
