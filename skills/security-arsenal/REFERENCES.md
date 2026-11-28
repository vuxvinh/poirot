<a id="external-reference-library"></a>

# Thư viện tài liệu tham khảo bên ngoài

Khi phần hướng dẫn trong repo chưa đủ sâu, dùng các bộ sưu tập sau để tìm checklist, ví dụ và công cụ. Bản gốc tổng hợp từ danh sách GitHub mà chủ dự án theo dõi. Tên repo được giữ để tìm đúng nguồn.

<a id="methodology--playbooks"></a>

## Phương pháp và quy trình kiểm thử

| Repo | Dùng khi cần |
|---|---|
| `KathanP19/HowToHunt` | Checklist theo IDOR, race, SSRF, OAuth, GraphQL và logic nghiệp vụ. |
| `HolyBugx/HolyTips` | Ghi chú, bài phân tích và checklist theo nhóm lỗi. |
| `daffainfo/AllAboutBugBounty` | Bộ kỹ thuật vượt bộ lọc và payload theo nhóm. |
| `KingOfBugbounty/KingOfBugBountyTips` | Các lệnh thu thập thông tin ngắn từ người kiểm thử. |
| `dwisiswant0/awesome-oneliner-bugbounty` | Lệnh Bash/awk để thu thập và sàng lọc nhanh. |
| `nahamsec/Resources-for-Beginner-Bug-Bounty-Hunters` | Tài liệu rộng cho người mới. |
| `OWASP/wstg` | Hướng dẫn kiểm thử bảo mật web và ma trận phạm vi kiểm tra. |
| `0xRadi/OWASP-Web-Checklist` | Bản checklist WSTG gọn để theo dõi đã kiểm tra gì. |
| `aufzayed/HowToHunt`, `sehno/Bug-bounty` | Tình huống và ví dụ bổ sung. |

<a id="disclosed-reports--writeups"></a>

## Báo cáo công khai và bài phân tích

| Repo | Nội dung |
|---|---|
| `devanshbatham/Awesome-Bugbounty-Writeups` | Bài viết phân theo nhóm lỗi. |
| `ngalongc/bug-bounty-reference` | Bộ tham khảo cũ hơn nhưng nhiều nội dung. |
| `B3nac/Android-Reports-and-Resources` | Báo cáo Android công khai từ HackerOne. |
| `arkadiyt/bounty-targets-data` | Dữ liệu phạm vi công khai H1/Bugcrowd/Intigriti/YWH/Immunefi; nguồn gốc mô tả cập nhật hàng giờ. |

<a id="tool-catalogues"></a>

## Danh mục công cụ

| Repo | Nội dung |
|---|---|
| `vavkamil/awesome-bugbounty-tools` | Công cụ bug bounty, rộng hơn plugin này. |
| `hahwul/WebHackersWeapons` | Danh sách công cụ có nhãn mức hoàn thiện. |
| `edoardottt/awesome-hacker-search-engines` | Công cụ tìm kiếm như Shodan/Censys và lựa chọn khác. |
| `qazbnm456/awesome-web-security` | Tài liệu học bảo mật web chuyên sâu. |
| `arainho/awesome-api-security` | Công cụ và tài liệu bảo mật API. |
| `4ndersonLin/awesome-cloud-security` | Công cụ và tài liệu đám mây. |
| `wong2/awesome-mcp-servers` | Danh mục máy chủ MCP để tham khảo tích hợp. |
| `awesome-android-root/awesome-android-root` | Công cụ Android. |

<a id="dorking--osint"></a>

## Truy vấn tìm kiếm và OSINT

`cipher387/Dorks-collections-list` là danh mục các bộ truy vấn; `sushiwushi/bug-bounty-dorks` dành cho website có chương trình công bố lỗi; `techgaun/github-dorks` giúp tìm dấu hiệu bí mật trên GitHub; `obheda12/GitDorker` tự động tìm theo truy vấn; `streaak/keyhacks` hướng dẫn xác minh khóa bị lộ có thực sự dùng được hay không.

<a id="subdomain-takeover"></a>

## Chiếm quyền tên miền con và tìm máy chủ gốc

| Repo | Nội dung |
|---|---|
| `EdOverflow/can-i-take-over-xyz` | Dấu nhận diện từng nhà cung cấp và cách xác minh tài nguyên có thể bị nhận lại. |
| `punk-security/dnsReaper` | Công cụ quét đã được wrapper `poirot/tools/takeover_scanner.sh` sử dụng. |
| `vincentcox/bypass-firewalls-by-DNS-history` | Dùng lịch sử DNS tìm IP gốc. |
| `m0rtem/CloudFail` | Tìm máy chủ gốc sau Cloudflare. |
| `spyboy-productions/CloakQuest3r` | Tìm IP gốc bị lộ sau Cloudflare/Sucuri. |

<a id="api-key-verification"></a>

## Xác minh khóa API

Tìm chuỗi giống khóa chưa đủ. `streaak/keyhacks` có mẫu yêu cầu cho từng nhà cung cấp như AWS, Stripe, Slack, Twilio để chứng minh khóa còn hoạt động và quyền thực tế trong phạm vi cho phép.

<a id="ai--agentic-security-skills-cross-pollination"></a>

## Tham khảo cách tổ chức công cụ bảo mật AI/agent

| Repo | Ý tưởng được bản gốc gợi ý tham khảo |
|---|---|
| `mukul975/Anthropic-Cybersecurity-Skills` | 754 skill bảo mật, đối chiếu MITRE ATT&CK/NIST CSF. |
| `SnailSploit/Claude-Red` | Skill kiểm thử bảo mật cho hệ thống Claude Skills. |
| `0xSteph/pentest-ai-agents` | Agent Claude Code chuyên cho nghiên cứu bảo mật. |
| `BehiSecc/bugSkills` | Chuyển báo cáo công khai thành kỹ năng có thể dùng lại. |
| `pikpikcu/airecon` | LLM tự triển khai kết hợp bộ điều phối công cụ recon. |
| `Armur-Ai/Pentest-Swarm-AI` | Mô hình nhiều agent cho cả quy trình pentest. |
| `BugTraceAI/reconftw-mcp` | Đưa reconftw ra giao diện MCP. |
| `naebo/mcp-external-recon-server` | Máy chủ MCP cho thu thập thông tin bên ngoài. |
| `ente0/mcpstrike` | Máy chủ công cụ pentest kết hợp client tự động dùng Ollama. |
