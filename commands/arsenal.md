---
description: "Xem công cụ bug bounty nào đã được cài trên máy và cách cài những công cụ còn thiếu. Dùng khi chuẩn bị máy mới hoặc kiểm tra khả năng tùy chọn của toolkit. Cú pháp: /arsenal hoặc /arsenal <tool-name>."
---

# /arsenal

Lệnh này kiểm tra danh mục công cụ bên ngoài mà plugin biết cách sử dụng. Nó giúp bạn phân biệt công cụ **đã cài**, **chưa cài** và chức năng cần thêm phụ thuộc trước khi chạy.

## Cách dùng

```
/arsenal                       # Bảng đầy đủ công cụ đã cài/còn thiếu.
/arsenal nuclei                # Xem gợi ý cài cho một công cụ.
```

## Những nhóm công cụ được quản lý

`poirot/tools/external_arsenal.sh` có thông tin của khoảng 50 công cụ trong phiên bản được tài liệu mô tả:

- **Recon, tìm thông tin mục tiêu:** subfinder, amass, assetfinder, bbot, theHarvester, dnsrecon, massdns, puredns, shuffledns, knockpy.
- **Kiểm tra host/cổng và xem hình ảnh:** httpx, dnsx, naabu, smap, aquatone, eyewitness.
- **Crawl và lấy URL:** katana, gau, waybackurls, waymore, hakrawler, gospider, cariddi.
- **Thử đường dẫn/tham số:** ffuf, feroxbuster, gobuster, arjun, x8.
- **Quét theo nhóm lỗi:** nuclei, dalfox, xsstrike, ghauri, sqlmap, fuxploider, log4j-scan, linkfinder.
- **Tìm secret:** trufflehog, noseyparker, gitleaks, shhgit, git-hound.
- **Hạ tầng đám mây:** s3scanner, cloud_enum, cloudfail, scoutsuite.
- **Chiếm quyền tên miền phụ:** dnsreaper, subjack.
- **Đối chiếu cơ chế chặn/WAF:** byp4xx, whatwaf, unwaf.
- **JWT/xác thực:** jwt_tool.
- **Phạm vi chương trình:** bbscope.
- **Ứng dụng di động:** mobsf, apkleaks, objection, jadx.
- **Thu thập thông tin công khai (OSINT):** maigret, pywhat, sublert.
- **Tiện ích dùng chung:** gf, qsreplace, anew, interactsh-client.

## Dùng helper từ script khác

Script khác có thể nạp `external_arsenal.sh` để chỉ chạy phần tùy chọn khi công cụ cần thiết có sẵn:

```bash
. "$(dirname "$0")/external_arsenal.sh"
if _have nuclei; then nuclei -l hosts.txt -severity high; fi
```

Ưu tiên gọi `_have <tool>` thay cho tự kiểm tra bằng `command -v`. Cách này giữ thông tin phát hiện công cụ và gợi ý cài đặt ở một nơi, tránh các script đưa ra hướng dẫn khác nhau.
