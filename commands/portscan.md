---
description: "Lập danh sách cổng mở và dịch vụ ngoài HTTP như SSH, cơ sở dữ liệu, Redis, Docker API, RDP. Cú pháp: /portscan <host> [--top 1000] [-p 22,6379] hoặc /portscan -l hosts.txt."
---

# /portscan

httpx/nuclei/katana tập trung nhiều vào web, nên có thể không thấy dịch vụ không nói HTTP. Lệnh này bổ sung bản đồ cổng/dịch vụ, ưu tiên các cổng cần kiểm tra quyền hoặc cấu hình.

## Cách dùng

```
/portscan target.com                 # Kiểm 100 cổng trong danh sách ưu tiên.
/portscan target.com --top 1000
/portscan target.com -p 22,6379,27017
/portscan -l recon/target.com/subdomains/resolved.txt --json
/portscan target.com --smap          # Dữ liệu thụ động Shodan, không probe target trực tiếp trong nhánh này.
```

Gọi trực tiếp:

```bash
poirot/tools/port_scanner.py target.com --top 1000
```

## Công cụ

Ưu tiên **naabu**, hỗ trợ quét SYN/CONNECT. Nếu thiếu thì dùng **smap**, dựa trên dữ liệu Shodan, không gửi probe trực tiếp tới host ở bước tra cứu này; hữu ích khi chỉ được trinh sát thụ động. Cả hai được đăng ký trong `poirot/tools/external_arsenal.sh`. Nếu đều thiếu, in gợi ý cài rồi thoát.

## Những cổng được đánh dấu

| Cổng | Dịch vụ | Điều cần xem |
|---|---|---|
| 6379 | Redis | Có xác thực/giới hạn mạng không; dữ liệu và thao tác nào bị lộ |
| 2375 | Docker API | API không xác thực có thể cấp quyền điều khiển container/host |
| 27017 | MongoDB | Quyền truy cập dữ liệu |
| 9200 | Elasticsearch | Index/query có bị mở không |
| 3306/5432/1433 | MySQL/PostgreSQL/MSSQL | DB lộ ra Internet và cơ chế xác thực |
| 3389 | RDP | Cấu hình/quyền/phiên bản cần đối chiếu |
| 445 | SMB | Null session và phiên bản/cấu hình liên quan |

Cổng web như 80/443/8080 vẫn được đếm nhưng không ưu tiên vì pipeline khác đã kiểm tra. **Cổng mở chưa phải bằng chứng có lỗ hổng**; các hướng RCE trong nguồn còn cần quyền/cấu hình cụ thể.

## Dùng kết quả

`/portscan` → xác định dịch vụ → chọn phép kiểm tra đúng giao thức và nằm trong scope. Có thể đưa danh sách subdomain đã phân giải từ `/recon` bằng `-l`. Chứng minh lượng dữ liệu/quyền tối thiểu cần thiết, thay vì mặc nhiên dump DB hay ghi tệp chỉ vì tìm thấy cổng.
