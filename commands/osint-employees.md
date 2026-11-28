---
description: "Thu thập email/tên nhân viên từ nguồn công khai rồi tạo biến thể username để chuẩn bị kiểm thử được cấp phép. LinkedIn và pydictor là tùy chọn bật riêng. Cú pháp: /osint-employees <target.com> [--with-linkedin] [--with-pydictor-social]."
---

# /osint-employees

Thu thập thông tin công khai và suy ra mẫu tên/email. Lệnh này không tự gửi phép thử xác thực. Địa chỉ tìm được cần đối chiếu đúng tổ chức và phạm vi kiểm thử.

## Cách dùng

```
/osint-employees target.com
/osint-employees target.com --with-linkedin                    # Bật tìm LinkedIn qua CrossLinked.
/osint-employees target.com --with-pydictor-social             # Thêm ứng viên mật khẩu theo dữ liệu tên cá nhân.
/osint-employees target.com --company "Acme Corp"              # Ghi đè tên công ty tự nhận diện.
/osint-employees target.com --sources duckduckgo,crtsh --limit 200
```

## Pipeline

1. **theHarvester** lấy email/tên từ search engine và CT. Nguồn mặc định: duckduckgo, brave, yahoo, mojeek, crtsh, certspotter, hackertarget, otx; thiết kế không yêu cầu key trả phí hay scraping LinkedIn riêng.
2. **Suy tên từ phần trước @:** john.smith@x.com→John Smith. Dạng mơ hồ jsmith bị bỏ vì không đủ cơ sở xác định tên đầy đủ.
3. **CrossLinked tùy chọn:** bật --with-linkedin để tìm tên qua Google/Bing dork LinkedIn, không đăng nhập LinkedIn.
4. **username-anarchy:** tạo hơn 32 dạng như john, j.smith, jsmith, smithj, js, john.smith.
5. **pydictor --extend tùy chọn:** bật --with-pydictor-social để tạo ứng viên theo tên kiểu firstname2025!, firstname123.

## Đầu ra

Trong `recon/<target>/osint/`: `theharvester.json` là dữ liệu gốc; `emails.txt` email duy nhất; `employee-names.txt` mỗi dòng First Last; `usernames.txt` biến thể username; `personal-passwords.txt` nếu bật pydictor social.

## Vì sao LinkedIn phải bật riêng

CrossLinked dùng truy vấn công khai như `site:linkedin.com "Company Name"`, nhưng một số chương trình coi việc nhận diện nhân viên theo cách này là trinh sát phục vụ social engineering và không cho phép. Đọc scope trước khi bật. Ít email ở nguồn mặc định là kết quả có thể bình thường, không phải lý do tự đổi sang nguồn ngoài phạm vi.

## Các giới hạn

Không scraping LinkedIn cần tài khoản (nguồn chủ động bỏ LinkedInDumper); không mặc định dùng DeHashed/IntelX/Shodan/Censys trả phí; không chạy spray; không tự ghép usernames với wordlists/ranked.txt. Ghi chú “PR #5 sẽ thêm spray” thuộc thời điểm viết; lệnh spray nay có tài liệu riêng, không làm bước này tự gửi login.

## Cài và gọi script

bash poirot/tools/external_arsenal.sh  # Xem công cụ có sẵn; cài công cụ còn thiếu theo môi trường.
