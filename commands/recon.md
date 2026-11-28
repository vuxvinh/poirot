---
description: "Chạy recon bằng poirot/tools/recon_engine.sh: tìm subdomain, host sống, công nghệ, cổng, URL, JS, thư mục/tham số, config lộ và workflow CI/CD. Nhận domain, IP, CIDR hoặc tệp danh sách. Cú pháp: /recon target.com."
---

# /recon

Điểm gọi chuẩn là **script có sẵn của dự án**. Khi thực hiện lệnh này, gọi script trực tiếp; phần giải thích các bước bên dưới dùng để hiểu kết quả, không phải để agent tự viết lại pipeline.

## Cách chạy

```bash
# Domain: tìm subdomain, crawl rồi fuzz.
bash poirot/tools/recon_engine.sh target.com

# CIDR: bỏ tìm subdomain, dùng nmap tìm host trong dải.
bash poirot/tools/recon_engine.sh 10.0.0.0/24

# IP đơn: khóa phạm vi, không tìm subdomain.
bash poirot/tools/recon_engine.sh 192.0.2.10

# File host đã chuẩn bị cho chương trình không cho wildcard:
bash poirot/tools/recon_engine.sh path/to/scope.txt

# Chế độ nhanh: bỏ amass và giảm phạm vi ffuf.
bash poirot/tools/recon_engine.sh target.com --quick
```

Script tự phân loại đầu vào:

- **Tệp đọc được:** mỗi dòng một host, nhận comment bắt đầu #; bỏ hẳn bước liệt kê subdomain.
- **CIDR `x.x.x.x/y`:** quét dải theo giới hạn nguồn mô tả tối đa /24 và khóa phạm vi.
- **IP đơn:** kiểm tra IP đó, khóa phạm vi.
- **Đầu vào khác:** xử lý như domain và chạy liệt kê đầy đủ.

Đầu ra ở `recon/<target>/`, hoặc `recon/<file-basename>/` khi dùng danh sách:

```
recon/<target>/
├── subdomains/all.txt
├── live/urls.txt
├── urls/all.txt
├── candidates/{xss,ssrf,idor,sqli,redirect,lfi}.txt
├── api-endpoints.txt
├── nuclei/findings.txt
└── cicd/summary.txt        (nếu phát hiện workflow CI/CD)
```

## Xử lý lỗi thường gặp

### Đưa tệp nhưng vẫn chạy liệt kê subdomain

Có thể command cũ khiến model tự dựng lại các bước thay vì gọi script. Dùng revision mới hoặc gọi trực tiếp:

```bash
bash poirot/tools/recon_engine.sh path/to/file.txt
```

Đầu log đúng sẽ có `[*] Domain-list target — loading <file> (skipping subdomain enum)`: đã nhận tệp danh sách và bỏ enum.

### Agent nói lặp nhưng không chạy gì

Gọi bash trực tiếp:

```bash
bash poirot/tools/recon_engine.sh target.com
```

Hoặc yêu cầu rõ: “Chạy `bash poirot/tools/recon_engine.sh target.com` và báo kết quả thực tế; dùng script hiện có.”

### Thiếu công cụ

```bash
bash poirot/tools/external_arsenal.sh  # Xem công cụ có sẵn; cài công cụ còn thiếu theo môi trường.
```

Các phụ thuộc được nguồn liệt kê: subfinder, dnsx, **httpx của ProjectDiscovery** (khác CLI thư viện Python cùng tên), katana, gau, nuclei, ffuf, nmap, gf, anew. Bộ cài công cụ xử lý các mục này.

## Đọc kết quả sau recon

1. Mở `recon/<target>/live/urls.txt`, xem các URL có tính năng đáng kiểm tra.
2. Đọc `recon/<target>/nuclei/findings.txt`, ưu tiên tín hiệu high/critical nhưng vẫn xác minh.
3. Đọc `recon/<target>/api-endpoints.txt` để chọn đối tượng/quyền cho IDOR.
4. Tìm trang quản trị bằng `grep -E "admin|jenkins|grafana|gitlab" recon/<target>/live/urls.txt`.
5. Chạy `/hunt target.com` trên dữ liệu đã thu được.

## Khi nên chuyển mục tiêu

Quy tắc 5 phút của nguồn khuyên chuyển hướng khi mọi host chỉ trả 403 dù đã đối chiếu bypass hợp lệ, hoặc chỉ có trang marketing tĩnh; không thấy API/tham số hữu ích; nuclei không có manh mối medium/high. Đây là quy tắc phân bổ thời gian, **không phải chứng nhận mục tiêu không có lỗi**.

## Bên trong script

Thứ tự/số bước có thể thay theo phiên bản; xem `poirot/tools/recon_engine.sh`:

1. Subfinder, Chaos nếu có `CHAOS_API_KEY`, amass, crt.sh, Wayback tìm subdomain.
2. Dnsx phân giải, httpx lấy status/title/công nghệ.
3. Nmap top-1000 trên host sống; CIDR có lượt quét rộng hơn theo cấu hình.
4. Katana crawl sâu, waybackurls/gau bổ sung URL lịch sử.
5. Gf phân loại ứng viên xss/ssrf/idor/sqli/redirect/lfi.
6. LinkFinder/SecretFinder đọc bundle JS.
7. Ffuf thử thư mục với `wordlists/common.txt`; nếu thiếu, chạy `python3 poirot/tools/hunt.py --setup-wordlists` một lần.
8. Arjun/x8 tìm tham số endpoint giá trị cao.
9. Đối chiếu đường config như .git, .env, wp-config.php, .DS_Store, swagger.json.
10. Sisakulint đọc workflow GitHub Actions tìm được.

Các playbook kiểm thử chủ động nằm ở `/hunt` và skill theo nhóm lỗi. Dữ liệu tìm được vẫn phải lọc theo scope trước khi thử tiếp.
