# Các agent chuyên trách

Thư mục này mô tả chín trợ lý AI, mỗi trợ lý phụ trách một công đoạn. Chúng đọc hướng dẫn, sử dụng công cụ phù hợp và trả kết quả cho bước tiếp; tên agent được giữ nguyên để khớp cấu hình.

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

Tài liệu nguồn mô tả các agent được gọi từ autopilot hoặc trực tiếp trong một phiên kiểm thử. Việc đọc bản dịch này không tự khởi chạy agent hay công cụ.
