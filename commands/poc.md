---
description: "Đóng gói bằng chứng tái hiện: request/response, curl, HAR, ảnh tùy chọn và evidence.md, mặc định che secret. Cú pháp: /poc capture <url> [-H ...] hoặc /poc from-request req.txt [--response resp.txt]."
---

# /poc

Tạo một gói bằng chứng có thể tái hiện thay vì chỉ ghi “đã thấy lỗi”: request cụ thể, response tương ứng, curl dùng lại, HAR để mở trong Burp/DevTools, ảnh tùy chọn và đoạn `evidence.md` cho báo cáo. Đây là dữ liệu mà `skills/report-writing` và `commands/report.md` cần dùng.

## Cách dùng

```
/poc capture https://api.target.com/v1/users/1 -H "Authorization: Bearer $TOK" \
     --target target.com --vuln-class idor --severity high --finding-id F-12

/poc from-request req.txt --response resp.txt --target target.com --vuln-class idor
```

Gọi trực tiếp:

```bash
# Trực tiếp: gửi request qua guard chống SSRF rồi đóng gói bằng chứng.
poirot/tools/poc_bundler.py capture <url> -X GET -H "Cookie: session=..." \
    --target t.com --vuln-class idor --severity high --finding-id F-12 --screenshot

# Ngoại tuyến: đóng gói request thô đã lưu, chẳng hạn từ Burp.
poirot/tools/poc_bundler.py from-request request.txt --response response.txt \
    --target t.com --vuln-class idor
```

## Cấu trúc gói

Thư mục `findings/<target>-<vuln-class>/evidence/<finding-id>/` có:

| Tệp | Vai trò |
|---|---|
| `request.http` | Request đã gửi, sau xử lý che bí mật mặc định |
| `response.http` | Response chứng minh kết quả |
| `repro.sh` | Curl tái hiện dùng biến môi trường cho secret |
| `evidence.har` | HAR 1.2 để nhập vào Burp/DevTools |
| `screenshot.png` | Ảnh tùy chọn, cố gắng chụp qua httpx khi có hỗ trợ |
| `evidence.md` | Phần bằng chứng đưa vào báo cáo |
| `bundle.json` | Manifest và SHA-256 của response body |

## Che secret mặc định

Cookie, bearer, API key và header như `Authorization`/`Cookie`/`Set-Cookie`/`X-Api-Key` bị che trong artifact. `repro.sh` tham chiếu `$AUTHORIZATION`, `$COOKIE`… để bạn nạp secret lúc chạy, thay vì ghi cứng vào tệp. `--no-redact` chỉ dành cho gói riêng được quản lý cục bộ; kiểm tra lại trước khi chia sẻ.

## Kiểm soát lúc thu bằng chứng

`capture` dùng opener có guard SSRF của `poirot/tools/safe_http.py` để chặn redirect tới metadata/host nội bộ theo chính sách. PUT/DELETE/PATCH bị từ chối nếu thiếu `--confirm-unsafe` vì có thể đổi trạng thái. Body đầy đủ được tính SHA-256 trong bundle.json; bản text có thể bị cắt nếu lớn, nhưng hash vẫn dựa trên body đầy đủ. Hash giúp kiểm tra tính toàn vẹn khi có bản gốc để đối chiếu; nó không tự chứng minh nội dung đúng.

## Gắn gói vào manh mối

```bash
lead_board.py touch <target> <lead_id> --status reported --finding-id F-12
```

`evidence.md` và ảnh còn xuất hiện trong mục finding của `/dashboard` để dễ truy lại khi viết báo cáo.
