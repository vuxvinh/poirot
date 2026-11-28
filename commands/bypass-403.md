---
description: "Đối chiếu phản hồi 403/401 bằng biến thể header, path, method, Content-Type và fingerprint WAF. Dùng byp4xx nếu có, dự phòng ma trận curl hơn 38 phép thử. Cú pháp: /bypass-403 <url> hoặc /bypass-403 -l <urls-file>."
---

# /bypass-403

Kiểm tra các tầng proxy/WAF/backend có hiểu cùng request khác nhau, khiến một đường bị chặn theo cách viết này nhưng tiếp cận được theo cách khác. Dùng trên endpoint và thao tác được phép kiểm thử.

## Cách dùng

```
/bypass-403 https://target.com/admin
/bypass-403 -l recon/target.com/live/status_403.txt
```

## Nhóm biến thể

| Nhóm | Ví dụ |
|---|---|
| Header IP/chuyển tiếp | X-Forwarded-For: 127.0.0.1, True-Client-IP, CF-Connecting-IP, X-Originating-IP, X-ProxyUser-Ip, Client-IP, Forwarded, X-Remote-Addr/IP, Via |
| Method override | X-HTTP-Method-Override và thay GET bằng POST/PUT/PATCH/TRACE theo phép thử được cấp |
| Đường dẫn | /%2e/, /%252e/, /.xxx, /xxx/, /xxx;/, /xxx..;/, /xxx%20, /xxx%09, //xxx, /./xxx |
| Hậu tố | /xxx.json, /xxx.html, /xxx.css, /xxx# |
| Content-Type | JSON/form-data POST, header trùng |
| Theo sản phẩm | TE+X-Forwarded-Host, comment SQL, Unicode, double slash; phụ thuộc cấu hình |

Nếu có `lobuhi/byp4xx` thì gọi công cụ đó; nếu thiếu dùng ma trận curl tích hợp.

## Fingerprint WAF

Dùng wafw00f nếu có; dự phòng dấu header/cookie như cf-ray, x-amzn, TS, incap_ses. Lưu `findings/bypass/<ts>/waf_fingerprint.txt` rồi dùng hướng thử phù hợp. Fingerprint là nhận diện sơ bộ, không bảo đảm vendor/phiên bản.

## Mã hóa payload riêng

```bash
poirot/tools/waf_encoder.py "' OR 1=1--" --class sqli
poirot/tools/waf_encoder.py "<script>alert(1)</script>" --class xss
poirot/tools/waf_encoder.py "<payload>" --layers 3   # Mã hóa URL ba lần.
poirot/tools/waf_encoder.py "<payload>" --json       # Đầu ra cho chương trình khác đọc.
```

`waf_encoder.py` tạo khoảng 20–40 biến thể nguồn mô tả: URL nhiều lớp, Unicode, HTML entity, comment SQL/phiên bản MySQL, hoa thường, thay toán tử/khoảng trắng, Base64 XSS, null byte. Luôn giữ cú pháp hợp lệ cho backend đang thử.

## Multipart riêng cho upload

```bash
poirot/tools/multipart_mutator.py --file shell.aspx --field file
poirot/tools/multipart_mutator.py --file shell.aspx --field file \
  --url https://target/upload --send
```

Mười hướng parser: boundary đơn giản/trùng hoa thường, part UTF-16LE, null byte boundary, tham số phụ Content-Disposition, phần dư sau terminator, Content-Type ảnh từng part, trộn CRLF/LF, boundary có khoảng trắng đầu, filename trùng. Mục tiêu là so dữ liệu WAF nhìn với dữ liệu ứng dụng dùng.

## Phân loại phản hồi

| Verdict | Điều kiện heuristic | Tệp |
|---|---|---|
| `bypassed` | Status phù hợp, body khác mẫu chặn, không có chữ ký WAF đã biết | bypass_hits.txt |
| `needs_review` | Có vẻ được nhưng nội dung mơ hồ | bypass_uncertain.txt |
| `blocked` | Khớp chữ ký hoặc độ dài gần mẫu chặn ±5% | bypass_blocked.txt |

Các status nguồn nhận gồm 200/201/204/301/302/401/500/502/503. Nếu có Python và `waf_response_analyzer.py`, dùng điểm: từ 60 blocked, 30–59 cần xem, dưới 30 bypassed. Nếu không dùng ba bước bash: danh sách status, regex body, chênh độ dài.

WAF có thể trả **200 với trang chặn/challenge**, nên script lấy baseline bằng payload XSS đã biết trước khi so. 401/500/502/503 có thể gợi request đã qua một lớp nhưng **không tự chứng minh origin đã chấp nhận hay có quyền nhạy cảm**. Kết luận công cụ cần được xác nhận bằng nội dung/hành động thật.

ID Log/Support/Incident được trích vào waf_fingerprint.txt để bên sàng lọc tra đúng request/quy tắc. Có thể phân tích sâu hơn:

```bash
poirot/tools/waf_response_analyzer.py --calibrate https://target.com --output /tmp/baseline.json
poirot/tools/waf_response_analyzer.py --classify --status 200 --body /tmp/resp.html \
  --headers /tmp/resp.hdr --baseline /tmp/baseline.json --metrics "200|2048|0.05" --format json
```

## Đánh giá tác động và kết quả

Một biến thể tiếp cận /admin, /api/internal hoặc /debug chỉ có tác động khi trả dữ liệu/quyền ngoài ý định. Nguồn gợi ý X-Original-URL ở một số proxy NGINX/Spring như hướng đặt giả thuyết. Lỗi phía sau có thể là IDOR/RCE/lộ dữ liệu; không gán mức thưởng từ status.

`findings/bypass/<timestamp>/` giữ byp4xx.txt nếu dùng công cụ ngoài, hoặc các tệp hits/uncertain/blocked. Dòng hit có định dạng `method|url|header|status|bodylen|verdict_json` để truy lại từng probe.
