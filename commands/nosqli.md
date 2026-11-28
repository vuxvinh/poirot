---
description: "Kiểm tra NoSQL injection kiểu JSON/toán tử trên MongoDB, Mongoose và hệ tương tự: $ne/$gt, query dấu ngoặc, blind $where. Cú pháp: /nosqli --login <url> --user-field email --pass-field password."
---

# /nosqli

Lệnh này kiểm tra trường hợp dữ liệu người dùng bị dùng như **toán tử truy vấn**. Ví dụ điều kiện bằng `{user: X, pass: Y}` có thể bị đổi thành “khớp nhiều giá trị” nếu server nhận object toán tử thay cho chuỗi tên/mật khẩu. Scanner SQL truyền thống thường không kiểm tra kiểu đầu vào này.

## Cách dùng

```
/nosqli --login https://t/api/login --user-field email --pass-field password
/nosqli --login https://t/api/login --baseline-user a@a.co --baseline-pass wrong
/nosqli --query "https://t/api/items?id=1"
```

Gọi trực tiếp:

```bash
poirot/tools/nosqli_scanner.py --login https://t/api/login \
  --user-field email --pass-field password --json
```

## Các dạng kiểm tra

| Kỹ thuật | Mẫu | Tín hiệu ban đầu |
|---|---|---|
| Toán tử thay điều kiện login | `{"email":{"$ne":null},"password":{"$ne":null}}` | Status/body khác mẫu đăng nhập sai |
| Biết tên user, đổi password thành toán tử | `{"email":"admin","password":{"$ne":""}}` | Tương tự |
| Regex khớp rộng | `{"$regex":".*"}` | Tương tự |
| Query dấu ngoặc Express/qs | `email[$ne]=&password[$ne]=` | In biến thể để đối chiếu thủ công |
| Blind qua thời gian | `{"$where":"sleep(5000)"}` | Nguồn dùng ngưỡng trễ từ 3,5 giây |

## Công cụ nhận diện thế nào

Trước tiên gửi request với thông tin đăng nhập sai làm **mẫu đối chứng**. Sau đó đánh dấu khi status 401/403 chuyển 200/302, hoặc cùng status nhưng body lệch hơn 25% hay hơn 64 byte, hoặc payload sleep làm chậm rõ rệt. Đây là heuristic: cần xác nhận phiên/dữ liệu thật, loại trang lỗi và nhiễu mạng trước khi kết luận.

Chế độ `--query` không có mẫu đối chứng nên không tự xác nhận; nó in biến thể để bạn so bằng Burp/Repeater.

## Tác động

Nếu login cấp đúng phiên của tài khoản khác từ toán tử được chèn, có thể là vượt xác thực/ATO. `$where` cho chạy JavaScript trong DB là vấn đề riêng về thực thi biểu thức; không tự đồng nghĩa RCE trên hệ điều hành. Báo cáo tác động thực tế đã chứng minh thay vì chỉ nhãn Critical do scanner gợi ý.
