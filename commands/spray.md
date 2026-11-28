---
description: "Password spray theo vòng, có xác nhận hostname, cảnh báo khóa tài khoản và audit. Hỗ trợ http-form, OAuth password grant, O365/Okta qua TREVORspray. Mặc định cách vòng 30 phút và jitter 60 giây. Cú pháp: /spray <url> --mode <mode> --users <file> --passes <file>."
---

# /spray

**Password spray** là thử một mật khẩu trên nhiều tài khoản rồi mới sang mật khẩu tiếp theo. Lệnh thực sự gửi yêu cầu đăng nhập, có nguy cơ khóa tài khoản, nên chỉ dùng khi chương trình cấp phép rõ cho loại kiểm thử và tần suất này. Đây là hướng dẫn công cụ, không phải thao tác được chạy trong lúc dịch.

## Các chế độ

| Mode | Đầu vào đăng nhập | Bộ chạy |
|---|---|---|
| http-form | Form POST username/password tùy biến | Python + urllib tích hợp |
| oauth | grant_type=password | Python + urllib tích hợp |
| o365 | Microsoft 365/Azure AD | trevorspray |
| okta | Okta SSO | trevorspray |

## Cách dùng

```
# Form HTTP cơ bản.
/spray https://target.com/login --mode http-form \
    --users users.txt --passes ranked.txt

# Form HTTP có trích token CSRF.
/spray https://target.com/login --mode http-form \
    --users users.txt --passes ranked.txt \
    --post-data "user={USER}&pass={PASS}&_token={CSRF}" \
    --csrf-extract 'name="_token" value="([^"]+)"' \
    --success-regex "Welcome" \
    --fail-regex "Invalid credentials"

# Luồng OAuth password grant.
/spray https://target.com/oauth/token --mode oauth \
    --users users.txt --passes ranked.txt \
    --oauth-client-id mobile-app \
    --oauth-scope "openid profile"

# Microsoft 365 qua TREVORspray.
/spray https://login.microsoftonline.com --mode o365 \
    --users users.txt --passes ranked.txt

# Dry-run chỉ chuẩn bị, không thử đăng nhập thật.
/spray https://target.com/login --mode http-form \
    --users users.txt --passes ranked.txt --dry-run
```

## Kiểm tra trước khi gửi

1. In hostname đích và yêu cầu nhập lại đúng để tránh thử nhầm target.
2. Tính số mật khẩu dự định thử trên mỗi tài khoản, cảnh báo nguy cơ vượt ngưỡng khóa.
3. Ghi mỗi lần thử vào `recon/<host>/spray/attempts-<timestamp>.jsonl`, gồm ts, round, user, pwd_sha256_prefix, status_code, looks_like_success, duration_ms. Không ghi password rõ; hash prefix vẫn cần quản lý như dữ liệu kiểm thử nhạy cảm.
4. Mỗi vòng lấy **một password × toàn bộ user**, để mỗi tài khoản gặp tối đa một lần thử trong vòng đó.

Ví dụ 3 user×3 password: vòng 1 Password1! cho alice/bob/charlie rồi nghỉ; vòng 2 Welcome2025 rồi nghỉ; vòng 3 Summer2024. Không có `--continue-on-hit` thì dừng khi phát hiện bộ đăng nhập có vẻ hợp lệ đầu tiên.

## Tần suất

| Cờ | Mặc định | Tác dụng |
|---|---|---|
| --delay <sec> | 1800 giây | Khoảng nghỉ giữa vòng |
| --jitter <sec> | 60 | Cộng/trừ ngẫu nhiên vào khoảng nghỉ |
| --aggressive | Tắt | Đổi delay=60, jitter=10; chỉ dùng nếu có phép và hạn mức tương ứng |

Nguồn chọn mặc định để giảm rủi ro smart lockout Microsoft nhưng không có khoảng nghỉ nào bảo đảm tránh khóa ở mọi tenant. Không dùng aggressive với O365 khi chưa được chương trình cho phép rõ.

## Nhận diện thành công

**http-form:** ưu tiên --success-regex khớp body; nếu có --fail-regex mà body không khớp, đánh dấu có thể thành công; redirect 3xx ra khỏi trang login cũng là heuristic. Các trường hợp còn lại không nhận thành công. Dùng regex lỗi cụ thể như `--fail-regex "Invalid|incorrect|wrong password"` để giảm báo nhầm, rồi xác nhận danh tính/quyền của phiên thật.

**oauth:** HTTP 200 với access_token trong JSON là tín hiệu thành công; 4xx như invalid_grant/401 là thất bại. Token được cấp còn phải đối chiếu scope và cơ chế MFA liên quan.

## Màn hình pre-flight

Hiển thị URL, mode, tệp user/password và số dòng, tổng lần thử, số vòng, khoảng nghỉ và thời gian dự kiến. Ví dụ nguồn có 50 user×10 password=500 lần, 10 vòng, 1800 giây+jitter và khoảng 5 giờ; yêu cầu nhập hostname rồi xác nhận cảnh báo lockout. Ước lượng “80% tài khoản có thể khóa” trong mẫu không phải phép đo thật; chính sách target mới quyết định.

## Cờ bỏ prompt

`--i-understand` bỏ hai prompt, nên tiêu đề “không thể bỏ qua” ở nguồn cần hiểu là thiết kế bước kiểm tra, không phải mọi prompt bị khóa vĩnh viễn. Theo nguồn, chỉ dùng sau dry-run sạch và có sign-off rõ của chương trình. Cờ không thay quyền kiểm thử hoặc đánh giá nguy cơ khóa.

## Audit mẫu

```json
{"ts":"2026-05-27T22:00:01Z","round":1,"user":"alice","pwd_sha256_prefix":"a3f2b8e1c0d4","status_code":401,"looks_like_success":false,"duration_ms":320}
{"ts":"2026-05-27T22:00:02Z","round":1,"user":"bob","pwd_sha256_prefix":"a3f2b8e1c0d4","status_code":302,"redirect_to":"/dashboard","looks_like_success":true,"duration_ms":410}
```

## Vị trí trong pipeline

wordlist-gen tạo ranked.txt; breach-check bổ sung thống kê HIBP; osint-employees tạo usernames.txt; cuối cùng spray mới kết hợp hai tệp để gửi login. Các bước chuẩn bị không tự cho phép bước thử đăng nhập.

## Phụ thuộc và script

bash poirot/tools/external_arsenal.sh  # Xem công cụ có sẵn; cài công cụ còn thiếu theo môi trường.
