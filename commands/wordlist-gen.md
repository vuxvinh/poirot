---
description: "Tạo wordlist mật khẩu theo từ trên website công ty: cewler thu từ, loại trùng/lọc độ dài rồi hashcat tạo biến thể. Lưu recon/<target>/wordlists/. Cú pháp: /wordlist-gen <target> [--depth N] [--mode minimal|balanced|aggressive]."
---

# /wordlist-gen

Tạo danh sách ứng viên từ nội dung công khai của mục tiêu. Wordlist là đầu vào cho kiểm thử được cấp phép, không phải dữ liệu mật khẩu thật đã biết của nhân viên.

## Cách dùng

```
/wordlist-gen target.com
/wordlist-gen target.com --depth 3
/wordlist-gen target.com --mode aggressive       # Khoảng 52 nghìn rule, chỉ dùng dò hash ngoại tuyến.
/wordlist-gen target.com --filter loose          # Giữ token cewler thô, kể cả CSS/URL slug.
/wordlist-gen target.com --min-len 6 --rate 3    # Crawl chậm hơn, tăng độ dài từ tối thiểu.
```

## Ba bước

1. **cewler** crawl `https://<target>`, mặc định depth 2, chữ thường và giới hạn tốc độ; ghi from-website.txt.
2. **Awk** loại trùng/lọc, ghi cleaned.txt. Strict mặc định: bắt đầu bằng chữ, chỉ chữ-số, tối đa 14 ký tự, bỏ token hỗn hợp từ 10 ký tự để giảm key mẫu, màu CSS và slug. Loose chỉ lọc độ dài/ký tự in được.
3. **hashcat --stdout -r <rules>** tạo biến thể hoa thường/l33t/năm/dấu chấm than/chữ số, ghi ranked.txt.

## Chế độ

| Mode | Rule | Số quy tắc nguồn ghi | Mục đích |
|---|---|---|---|
| minimal | top10_2025.rule | Khoảng 10 | Ít biến thể, giảm số ứng viên |
| balanced, mặc định | best66.rule | Khoảng 66 | Cân bằng độ rộng/công sức |
| aggressive | OneRuleToRuleThemAll.rule | 52.014 | Chỉ cho kiểm tra hash ngoại tuyến được phép; quá nhiều để spray trực tuyến |

## Tệp kết quả và ví dụ

`recon/<target>/wordlists/from-website.txt` là từ thô; `cleaned.txt` đã lọc; `ranked.txt` là ứng viên cuối. Ví dụ nguồn chạy quotes.toscrape.com thu 3199 từ, còn 3159 và tạo 31.182 ứng viên minimal. Đó là log minh họa; số thực tùy nội dung/phiên bản lọc.

```
absurdist        absurdist!       absurdist1       absurdist123
absurdist2025    Absurdist        ABSURDIST        absurdistabsurdist
```

Các từ về sản phẩm, thành phố văn phòng, mã dự án hoặc tên có thể giúp tạo giả thuyết sát bối cảnh hơn wordlist chung. Không có bằng chứng từ công khai rằng nhân viên thật dùng các mật khẩu này; kiểm thử trực tuyến vẫn cần phép và giới hạn riêng.

## Phụ thuộc và phạm vi chức năng

bash poirot/tools/external_arsenal.sh  # Xem công cụ có sẵn; cài công cụ còn thiếu theo môi trường.

Tệp nguồn viết ở mốc các PR đang phát triển: PR #3 dự kiến OSINT/pydictor, #4 HIBP, #5 spray. Các chức năng đó được mô tả ở command riêng trong repo; **wordlist-gen tự nó không chạy spray**, không tự gộp OSINT và không thay breach-check để lấy thống kê rò rỉ.
