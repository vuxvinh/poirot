---
description: "Tìm tài nguyên lưu trữ cloud và IP máy chủ gốc của mục tiêu bằng S3Scanner, cloud_enum và CloudFail hoặc phương án DNS dự phòng. Cú pháp: /cloud-recon --keyword <name> hoặc /cloud-recon --cf-bypass <domain>."
---

# /cloud-recon

Tìm bucket/tài nguyên lưu trữ cấu hình quá rộng và các IP có thể là máy chủ gốc phía sau Cloudflare. **Origin IP** là IP máy chủ phục vụ nội dung gốc; biết IP này có thể giúp kiểm tra xem bảo vệ ở origin có tương đương lớp proxy/WAF hay không.

## Cách dùng

```
/cloud-recon --keyword acme
/cloud-recon --keyword acme --s3-only
/cloud-recon --cf-bypass api.target.com
```

## Công cụ được gọi

| Công cụ | Chế độ | Kết quả cần tìm |
|---|---|---|
| `s3scanner` | `--keyword` | Bucket tồn tại và quyền công khai/liệt kê trên AWS, DigitalOcean Spaces, Wasabi, Linode |
| `cloud_enum` | `--keyword` | Tài nguyên AWS S3, Azure blob/file/queue và GCP Storage từ các biến thể tên |
| `cloudfail` | `--cf-bypass` | IP origin được gợi ý từ lịch sử DNS |

Nếu thiếu `cloudfail`, script dùng crt.sh và dig, rồi đánh dấu subdomain trỏ tới IP ngoài dải Cloudflare đã công bố. Đây là **ứng viên origin**, cần đối chiếu quyền sở hữu và nội dung thật trước khi kết luận.

## Cách hiểu tác động

Bucket công khai chứa PII hoặc bản sao lưu nhạy cảm có thể có tác động cao; nguồn nêu khoảng High–Critical và $1K–$10K+ như ví dụ, không phải mức bảo đảm. IP origin lộ chỉ có giá trị bảo mật rõ hơn khi chứng minh tiếp cận được nội dung/quyền mà lớp WAF dự kiến ngăn, hoặc nối được với lỗi khác. Việc tìm thấy bucket/IP không tự đưa tài nguyên đó vào scope; vẫn đối chiếu phạm vi chương trình.

## Kết quả lưu ở đâu

Thư mục `findings/cloud/<timestamp>/` chứa:

- `s3scanner.txt`: bucket tồn tại và thông tin quyền.
- `cloud_enum.txt`: các kết quả tìm kiếm đa cloud.
- `cloudfail.txt` hoặc `non_cf_ips.txt`: danh sách IP có thể là origin.
