---
description: "Kiểm tra CRLF/HTTP response splitting và host-header injection: chèn Set-Cookie, ảnh hưởng cache hoặc liên kết reset. Cú pháp: /crlf <url> [--host-header] hoặc /crlf -l urls.txt."
---

# /crlf

CR/LF là các ký tự xuống dòng dùng để phân tách thành phần giao thức HTTP. Lệnh này đưa các dạng mã hóa của chúng vào path/query, tùy chọn thêm Host/header chuyển tiếp, rồi kiểm tra xem dữ liệu đó có tạo thành **header riêng trong response** hay không.

## Cách dùng

```
/crlf "https://target.com/redirect?url=x"
/crlf https://target.com/ --host-header
/crlf -l recon/target.com/urls/params.txt --json
```

Gọi trực tiếp:

```bash
poirot/tools/crlf_scanner.py "https://target.com/r?u=x" --host-header
```

## Nhóm đầu vào được thử

| Nhóm | Ví dụ trong nguồn |
|---|---|
| CRLF mã hóa | `%0d%0a`, `%0a`, `%0d`, `%250d%250a` (mã hóa hai lần) |
| Header nối dòng | `%0d%0a%20Set-Cookie:...` |
| Biến thể Unicode/UTF-8 | `%E5%98%8A%E5%98%8D` để kiểm tra khác biệt giải mã; hiệu quả phụ thuộc parser |
| Unicode kiểu IIS | `%u000d%u000a` |
| Host/chuyển tiếp | `Host: evil`, `X-Forwarded-Host`, `Forwarded: host=`, CRLF trong Host |

Chuỗi đánh dấu là `Set-Cookie: crlftest=1`. Nếu một **header Set-Cookie thực sự** xuất hiện do đầu vào kiểm thử, đó là bằng chứng chèn header; chuỗi chỉ nằm trong body không có cùng ý nghĩa.

## Những tác động cần kiểm tra tiếp

- Chèn cookie có thể hỗ trợ session fixation, tùy cách ứng dụng quản lý phiên.
- Chèn Location có thể tạo redirect hoặc đi vào luồng OAuth.
- Chèn body có thể tạo XSS nếu được trình duyệt thực thi trong điều kiện thực tế.
- Host-header injection có thể đầu độc reset link hoặc cache khi ứng dụng tin host do người gửi chọn.

Mỗi bước cần chứng minh riêng; có CRLF không tự xác nhận mọi tác động trong danh sách.

## Lưu ý về request gửi đi

`urllib` của Python từ chối CR/LF thô trong URL. Vì vậy script dùng biến thể **đã mã hóa** để gửi, đúng với mục đích kiểm tra bước giải mã ở phía server. Phần host-header còn đánh dấu khi host kiểm thử xuất hiện trong response Location: đây là manh mối redirect/reset poisoning, có thể có ngay cả khi không chèn được CRLF đầy đủ.
