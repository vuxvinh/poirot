---
description: "Tìm tham số HTTP ẩn bằng Arjun hoặc x8 để đặt giả thuyết IDOR, SSRF, LFI, redirect và lỗi quyền. Cú pháp: /param-discover <url> hoặc /param-discover -l <urls-file>."
---

# /param-discover

Tìm những tham số server nhận nhưng giao diện/liên kết không dùng công khai. Endpoint trả phản hồi chung có thể thay đổi hành vi khi có `id`, `user`, `redirect`, `file` hoặc `debug`. **Tham số được nhận chưa tự là lỗ hổng**; nó giúp chọn đầu vào cần kiểm tra tiếp.

## Cách dùng

```
/param-discover https://api.target.com/v2/user
/param-discover -l recon/target.com/live/urls.txt
```

## Công cụ

`poirot/tools/param_discovery.sh` ưu tiên Arjun để so khác biệt response và xuất JSON, dự phòng x8 viết bằng Rust cho danh sách lớn. Gợi ý cài nguồn nêu:

```
pipx install arjun
# Hoặc dùng cách sau.
cargo install x8
```

## Đặt giả thuyết từ tham số

- `redirect`/`next`: kiểm tra đích chuyển hướng, SSRF hoặc chuỗi OAuth tùy sink.
- `id`/`user_id`: đối chiếu quyền đối tượng giữa tài khoản.
- `file`/`path`/`template`: kiểm tra đường đọc/include/template.
- `debug`/`admin`: xem server có tin cờ từ client để cấp quyền/đổi chế độ không.
- `callback`/`jsonp`: xem cách dựng JavaScript và khả năng XSS.

Chuyển URL cùng tham số sang `/hunt --vuln-class <best-fit>` theo nhóm phù hợp.

## Kết quả

Trong `findings/params/<timestamp>/`, `arjun.json`/`arjun_summary.txt` ánh xạ endpoint với tham số tìm được; `x8.txt` chứa các khác biệt khi dùng x8. Đọc lại response để loại khác biệt ngẫu nhiên/cache/rate limit.
