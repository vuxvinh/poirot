---
description: "Tổng hợp tài nguyên trong scope của một chương trình từ HackerOne, Bugcrowd, Intigriti, YesWeHack và Immunefi bằng bbscope hoặc bounty-targets-data. Cú pháp: /scope-aggregate <program-handle> [--platform h1|bc|it|ywh|imf|all]."
---

# /scope-aggregate

Lấy danh sách mục tiêu được chương trình công khai cho phép để chuẩn bị đầu vào recon, giảm thao tác sao chép thủ công từ từng nền tảng. Kết quả tổng hợp vẫn cần đối chiếu chính sách gốc, nhất là wildcard và mục loại trừ.

## Cách dùng

```
/scope-aggregate shopify
/scope-aggregate yelp --platform h1
/scope-aggregate --list-programs --platform h1
```

## Hai nguồn được thử

`poirot/tools/scope_aggregator.sh` ưu tiên **bbscope** (`sw33tLie/bbscope`), lấy nhiều nền tảng bằng tài khoản/API token cấu hình trong môi trường như `H1_USERNAME`, `H1_API_KEY`, `BUGCROWD_EMAIL`. Nếu không có kết quả thì dùng **bounty-targets-data** (`arkadiyt/bounty-targets-data`), bản dữ liệu công khai mà nguồn mô tả cập nhật hằng giờ, không cần đăng nhập.

Lưu tại `~/.cache/poirot/scope/<program>.scope.txt`, mỗi dòng một host. Script bỏ ký hiệu wildcard để tạo seed domain; việc chuyển đổi này không giữ toàn bộ ý nghĩa chính sách, nên cần kiểm tra lại trước khi chạy.

## Bước tiếp

```
/scope ~/.cache/poirot/scope/<program>.scope.txt   # Người kiểm thử xác minh.
/recon ~/.cache/poirot/scope/<program>.scope.txt   # Đưa vào recon theo chế độ file danh sách domain.
```

`recon_engine.sh` nhận được tệp thay cho một domain: đọc từng dòng làm mục tiêu có sẵn và bỏ bước liệt kê subdomain. Cách này phù hợp khi chương trình chỉ cho một số host chính xác.

## Giới hạn

Với scope `*.target.com`, kết quả domain chỉ là **điểm bắt đầu**; vẫn chạy `/recon target.com` theo wildcard được cấp. Với chương trình riêng tư, bản dump công khai không chứa lời mời/scope riêng; cần bbscope có credential được cấp hoặc khai báo scope từ chính sách bạn được phép xem.
