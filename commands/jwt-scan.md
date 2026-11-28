---
description: "Phân tích và tạo biến thể JWT ngoại tuyến: alg:none, nhầm RS256/HS256, dò secret yếu và xem claim. Cú pháp: /jwt-scan <token> [--analyze|--alg-none|--confuse --public-key pub.pem|--crack --wordlist f]."
---

# /jwt-scan

Phân tích JWT và tạo token kiểm thử ngay trên máy, không cần mạng cho bước tạo/kiểm tra chữ ký. Phần mật mã dùng thư viện chuẩn. **Tạo được token chưa chứng minh vượt xác thực**; cần xác nhận server nhận token và cấp quyền ngoài ý định.

## Cách dùng

```
/jwt-scan <token> --analyze
/jwt-scan <token> --alg-none
/jwt-scan <token> --confuse --public-key pub.pem --set role=admin
/jwt-scan <token> --crack --wordlist wordlists/jwt-secrets.txt
```

Gọi trực tiếp:

```bash
poirot/tools/jwt_scanner.py "$TOKEN" --analyze
poirot/tools/jwt_scanner.py "$TOKEN" --crack --wordlist secrets.txt
```

## Các chế độ

| Cờ | Việc thực hiện | Điều kiện có thể dẫn tới lỗi |
|---|---|---|
| `--alg-none` | Bỏ chữ ký, thử none/None/NONE/nOnE | Server tin thuật toán từ header mà không bắt buộc thuật toán ký đúng |
| `--confuse --public-key` | Dùng public key RSA làm secret HMAC để ký HS256 | Bộ xác minh không ràng buộc thuật toán và loại khóa |
| `--crack --wordlist` | Thử từ trong wordlist để tìm secret HS256 | Secret yếu/dễ đoán |
| `--analyze` | Xem alg, exp, claim mang quyền như role/is_admin/scope và kid | Phân tích tĩnh, giúp chọn giả thuyết; chưa xác nhận server có lỗi |

`--set key=value` có thể dùng nhiều lần để thay claim ở chế độ tạo token, ví dụ `--set role=admin --set sub=1`.

## Trình tự kiểm tra

1. Chạy `--analyze` để hiểu header/claim và chọn phép thử.
2. Tạo token bằng `--alg-none` hoặc `--confuse` với claim phù hợp tài khoản thử.
3. Gửi token tới endpoint cần đăng nhập; đối chiếu danh tính và quyền thực sự được server cấp. Đây mới là cơ sở kết luận vượt xác thực/nâng quyền; mức độ phụ thuộc tác động.

Public key cho chế độ confuse có thể được công bố tại `/jwks.json` hoặc `/.well-known/jwks.json`. Nguồn còn gợi ý chứng chỉ TLS/endpoint xác minh, nhưng khóa TLS không mặc nhiên là khóa ký JWT; cần xác định đúng khóa ứng dụng dùng.
