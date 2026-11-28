# Các lệnh slash

Các tệp ở đây mô tả command mà bộ cài đưa vào môi trường agent, chẳng hạn `~/.claude/commands/`. Bản gốc ghi “33 lệnh”, nhưng repo đã có thêm file; dùng danh sách thực tế để tra cứu. Giữ nguyên tên slash và cờ khi nhập lệnh.

## Quy trình chính

| Lệnh | Mục đích |
|:---|:---|
| `/recon` | Thu thập subdomain, host sống, URL, công nghệ và tín hiệu scanner |
| `/hunt` | Kiểm thử IDOR, SSRF, XSS, SQLi, quyền và logic trên dữ liệu đã có |
| `/validate` | Bộ 7 câu hỏi và 4 cửa kiểm tra trước báo cáo |
| `/report` | Tạo bản báo cáo cho HackerOne/Bugcrowd/Intigriti/Immunefi |
| `/autopilot` | Điều phối scope→recon→hunt→validate→report với checkpoint |

## Recon và khám phá

`/surface` xếp ưu tiên; `/scope-aggregate` tổng hợp scope; `/cloud-recon` tài nguyên cloud; `/param-discover` tham số; `/secrets-hunt` credential lộ; `/takeover` tên miền con bỏ trống; `/scan-cves` CVE; `/bypass-403` khác biệt parser/quyền ở đường bị chặn.

## Kiểm tra chuyên biệt

`/graphql-audit` kiểm tra GraphQL. Các lệnh scanner khác:

| Lệnh | Nội dung |
|---|---|
| `/cors` | Origin tùy ý/null, credentials và cách so domain |
| `/crlf` | CRLF/response splitting và Host header |
| `/nosqli` | Toán tử NoSQL, auth bypass và blind theo thời gian |
| `/jwt-scan` | Phân tích JWT/none/nhầm thuật toán/dò secret ngoại tuyến |
| `/oob` | Ghép callback với phép thử blind |
| `/llm-redteam` | Bộ tình huống injection/jailbreak/lộ prompt/exfil cho endpoint chat |

## Web3 và credential

`/web3-audit`, `/token-scan` dành cho hợp đồng/token. `/wordlist-gen`, `/osint-employees`, `/breach-check` chuẩn bị dữ liệu; `/spray` là bước gửi đăng nhập cần được cấp phép riêng.

## Phiên và tiện ích

`/pickup` tiếp tục phiên; `/intel` thông tin mới; `/chain` nối lỗi; `/scope` xác nhận phạm vi; `/triage` sàng lọc nhanh; `/remember` lưu bài học; `/memory-gc` quản lý dung lượng; `/arsenal` xem công cụ đã cài. Các command bổ sung như dashboard, poc, verify, domxss, screenshot và portscan có file hướng dẫn riêng trong thư mục này.
