---
description: "Tìm credential lộ trong thư mục, lịch sử Git, bundle JS của recon hoặc tổ chức GitHub. Dùng trufflehog, noseyparker, gitleaks; nếu thiếu thì tìm regex. Cú pháp: /secrets-hunt --filesystem <dir> | --git <repo> | --js-bundle <recon-dir> | --github-org <org>."
---

# /secrets-hunt

Tìm API key, token và thông tin xác thực bị lộ, đồng thời xác minh khả năng hoạt động nếu scanner hỗ trợ. Chuỗi trông giống khóa mới là một manh mối; cần xác định chủ tài khoản, quyền và phạm vi được phép xác minh.

## Cách dùng

```
/secrets-hunt --filesystem /path/to/project
/secrets-hunt --git https://github.com/target/repo
/secrets-hunt --js-bundle recon/target.com
/secrets-hunt --github-org acme-corp           # Cần biến môi trường GITHUB_TOKEN.
```

## Scanner

Script chọn công cụ sẵn có phù hợp:

| Công cụ | Điểm mạnh |
|---|---|
| `trufflehog` | Có thể xác minh khóa qua API nhà phát hành như AWS/Slack/Stripe/GitHub |
| `noseyparker` | Xử lý lịch sử Git lớn, gom mẫu trùng |
| `gitleaks` | Bộ quy tắc mặc định thuận tiện cho repo |

Nếu không có scanner nào, script vẫn chạy regex và xuất kết quả để đọc thủ công. Nguồn gợi ý `brew install trufflehog` nếu cần đầu ra đã được công cụ xác minh.

## Đánh giá giá trị kết quả

Credential AWS/GCP/Slack/Twilio/OpenAI còn hoạt động và có quyền nhạy cảm có thể có tác động cao. Nguồn nêu High–Critical/$1K–$10K+ như ví dụ; mức thật phụ thuộc quyền, chương trình và dữ liệu. Chế độ verified-only giúp giảm khóa mẫu/đã thu hồi; JS bundle là một nơi đáng rà vì frontend có thể vô tình chứa secret.

## Xác minh trước khi gửi

Tham khảo `streaak/keyhacks` để hiểu phép xác minh từng provider. Chỉ gửi khóa thuộc target và nằm trong scope. Dùng phép xác minh tối thiểu được cho phép, không mở rộng sang hành động trên tài khoản cloud ngoài mục đích chứng minh quyền; nguồn lưu ý nhiều chương trình loại phần đó khỏi phạm vi.

## Kết quả

`findings/secrets/<timestamp>/` có thể chứa `trufflehog.jsonl` (đã xác minh), `noseyparker.jsonl` (nhóm match trong lịch sử), `gitleaks.json` (match bộ quy tắc), `regex_hits.txt` (cần sàng lọc thủ công).
