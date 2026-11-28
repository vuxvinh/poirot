---
description: "Kiểm tra CORS: phản chiếu origin tùy ý, tin origin null, đọc dữ liệu có phiên, so khớp domain yếu và hạ giao thức HTTPS xuống HTTP. Cú pháp: /cors <url> [--cookie \"session=...\"] hoặc /cors -l urls.txt."
---

# /cors

CORS quy định website ở origin nào được trình duyệt cho đọc phản hồi từ một origin khác. Lệnh này tìm cấu hình có thể cho trang của bên ngoài đọc dữ liệu của người đang đăng nhập. Công cụ gửi nhiều header `Origin` rồi xem `Access-Control-Allow-Origin` (ACAO) và `Access-Control-Allow-Credentials` (ACAC).

## Cách dùng

```
/cors https://api.target.com/me
/cors https://api.target.com/me --cookie "session=abcd1234"
/cors -l recon/target.com/urls/api-endpoints.txt --json
```

Gọi script trực tiếp:

```bash
poirot/tools/cors_scanner.py https://api.target.com/me --cookie "session=..."
```

## Những trường hợp được đối chiếu

| Origin gửi đi | Điều cần phát hiện |
|---|---|
| `https://evil.example` | Server phản chiếu origin bất kỳ |
| `null` | Tin origin null từ iframe sandbox hoặc một số data URI |
| `https://api.target.com.evil.example` | Kiểm tra tên miền bằng chuỗi/regex không chặt |
| `https://notapi.target.com` | Nhận nhầm host có chuỗi gần giống |
| `https://attacker.api.target.com` | Tin mọi tên miền con; có thể nối với takeover |
| `http://api.target.com` | Tin bản HTTP dù ứng dụng dùng HTTPS |

## Đọc mức độ nghiêm trọng

Nguồn gắn nhãn Critical cho origin tùy ý kèm `ACAC: true`, High cho origin null kèm credentials, Medium cho một số đường không dùng cookie/hạ giao thức, Info cho `ACAO: *` ở dữ liệu công khai. Đây là cách định hướng của công cụ; kết luận thực tế phải dựa vào dữ liệu đọc được và điều kiện của trình duyệt.

`ACAO: <origin của bên ngoài>` cộng `ACAC: true` có thể cho `fetch(url, {credentials:'include'})` đọc phản hồi có phiên nếu cookie/chính sách trình duyệt cho phép gửi phiên. Nạp cookie còn hiệu lực bằng `--cookie` giúp kiểm tra đường có xác thực, nhưng cần PoC trình duyệt để chứng minh trang bên ngoài thực sự đọc được body. Origin phản chiếu không credentials chưa đủ nếu người tấn công không có cách mang thông tin xác thực cần thiết.

## Nối tác động

Đọc được phản hồi → thấy PII, API key hoặc CSRF token → chứng minh hành động tiếp theo nếu có. Với quy tắc tin subdomain, xem [takeover](takeover.md): chỉ khi subdomain thật sự bị kiểm soát và CORS cho đọc dữ liệu có phiên thì mới có chuỗi hoàn chỉnh.
