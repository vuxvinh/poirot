---
description: "Tìm subdomain takeover từ CNAME/tài nguyên bỏ trống. Dùng dnsReaper, dự phòng subjack hoặc curl với chữ ký dịch vụ. Cú pháp: /takeover <subdomains-file> hoặc /takeover --recon <recon-dir>."
---

# /takeover

Tìm subdomain vẫn trỏ tới dịch vụ bên ngoài nhưng tài nguyên phía dịch vụ đã bị bỏ. Nếu nhà cung cấp cho phép người khác đăng ký lại đúng tài nguyên đó, họ có thể phục vụ nội dung dưới subdomain của mục tiêu.

## Cách dùng

```
/takeover recon/target.com/subdomains/all.txt
/takeover --recon recon/target.com           # Cách tương đương.
```

## Trình tự công cụ

`poirot/tools/takeover_scanner.sh` lần lượt thử:

1. **dnsReaper** (`punk-security/dnsReaper`): nhiều chữ ký, xuất JSON.
2. **subjack** (`haccer/subjack`): công cụ quét nhanh viết bằng Go.
3. **curl + grep chữ ký:** phương án tối thiểu khi thiếu scanner chuyên dụng, độ bao phủ thấp hơn.

## Xác nhận và báo cáo

Nguồn nêu mức $500–$5K tùy giá trị của subdomain. Trước khi gửi, xác minh nhà cung cấp **thực sự cho đăng ký/gắn lại tài nguyên đó ở hiện tại**. Dấu lỗi như NoSuchBucket không đủ: một số nền tảng đã chặn nhận lại tên hoặc yêu cầu xác minh domain.

Nếu chương trình cho phép chứng minh quyền kiểm soát, chỉ tạo nội dung đánh dấu/ảnh cần thiết; không phục vụ nội dung cho người dùng thật hoặc tương tác bằng danh tính thương hiệu. Tra `EdOverflow/can-i-take-over-xyz` cho điều kiện/chữ ký từng nhà cung cấp rồi kiểm tra lại trên mục tiêu.

## Kết quả

`findings/takeover/<timestamp>/` giữ JSON/text scanner và `fingerprint_grep.txt` tóm tắt phản hồi đáng chú ý. Phân biệt rõ ứng viên và takeover đã được xác nhận trong báo cáo.
