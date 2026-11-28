---
description: "Xếp wordlist bằng số lần xuất hiện trong dữ liệu Pwned Passwords của HIBP, dùng tiền tố 5 ký tự SHA-1 thay cho gửi mật khẩu. Cú pháp: /breach-check <wordlist> [--min-count N] [--max-count N] [--with-counts]."
---

# /breach-check

Bổ sung thống kê HIBP cho ứng viên từ wordlist-gen trước khi cân nhắc kiểm thử tiếp. Count cho thấy mật khẩu xuất hiện bao nhiêu lần trong dữ liệu rò rỉ mà dịch vụ biết; **không chứng minh nhân viên mục tiêu dùng mật khẩu đó**, cũng không xác nhận credential target đang hợp lệ.

## Cách dùng

```
/breach-check recon/target.com/wordlists/ranked.txt
/breach-check ranked.txt --with-counts                              # Đồng thời xuất TSV.
/breach-check ranked.txt --max-count 1000000                        # Bỏ mật khẩu quá phổ biến, trên một triệu lần xuất hiện trong nguồn tra.
/breach-check ranked.txt --min-count 1                              # Chỉ giữ ứng viên từng xuất hiện trong dữ liệu được tra, chưa chứng minh mục tiêu đang dùng.
/breach-check ranked.txt --limit 5000                               # Thử 5.000 mục đầu theo thứ tự từ điển trước.
/breach-check ranked.txt --limit 5000 --shuffle                     # Lấy ngẫu nhiên 5.000 mục để giảm lệch do sắp ASCII.
```

## Cách tra cứu k-anonymity

Tính SHA-1 cục bộ, chỉ gửi **5 ký tự đầu** tới `api.pwnedpasswords.com/range/{prefix}`. Dịch vụ trả các suffix/count cùng prefix, công cụ so đầy đủ ở máy để lấy count tương ứng. Header Add-Padding bổ sung dòng đệm nhằm giảm khả năng suy từ kích thước phản hồi. Dịch vụ không nhận mật khẩu rõ hay toàn hash từ request này, nhưng vẫn nhận prefix.

## Diễn giải count theo nguồn

| Count | Cách nguồn dùng để ưu tiên |
|---|---|
| 0 | Chưa có trong tập HIBP; có thể đặc thù công ty, ngẫu nhiên hoặc đơn giản chưa được ghi nhận |
| 1–1.000 | Đã từng xuất hiện nhưng ít phổ biến, nguồn ưu tiên nhóm này |
| 1K–1M | Phổ biến hơn, có thể đã được nhiều bộ thử dùng |
| Trên 1M | Rất phổ biến như password/123456; nguồn khuyên loại khỏi lượt thử hạn chế |

Mặc định tệp được sắp **giảm dần count**; muốn bám ưu tiên nhóm ít phổ biến trong bảng phải dùng bộ lọc/count phù hợp, không mặc nhiên lấy đầu danh sách.

## Ví dụ của nguồn

Count mẫu: 123456 là 209.972.844, password 52.256.179, qwerty 30.799.395, Password123 1.505.362, letmein 1.406.394, flexdemo 180; twilio2025 và chuỗi ngẫu nhiên mẫu đều 0. Đây là ảnh chụp dữ liệu ở thời điểm nguồn viết. “flexdemo=180” chỉ là 180 lần xuất hiện được dịch vụ đếm, không xác nhận 180 người khác nhau.

## Đầu ra và pipeline

`<input>-ranked.txt` chứa mỗi dòng một mật khẩu theo count giảm dần; thêm --with-counts có `<input>-ranked-counts.tsv` với `count\tpassword`. Ghép cùng username từ osint-employees ở bước được phép; `--max-count 1000000` là ví dụ lọc bỏ nhóm quá phổ biến. File này đã bổ sung thống kê rò rỉ, không phải danh sách credential đã xác minh với target.

## Hiệu năng

Nguồn ước lượng khoảng 25 request/giây, mặc định 20 luồng, khoảng 1500 request/phút; 1K/10K/100K ứng viên lần lượt cỡ 50 giây/5 phút/50 phút. Đây là ước lượng phụ thuộc API/cache/mạng; tuân theo phản hồi rate limit. Gom theo prefix giảm số request; nguồn dự tính 300K ứng viên có khoảng 270K prefix khác nhau, tỷ lệ thực tùy phân bố hash. Dùng --limit hoặc minimal để giảm tập đầu vào lớn.

## Phụ thuộc

Python 3.9+ với urllib, hashlib, ThreadPoolExecutor, không cần gói ngoài. Script trực tiếp: `poirot/tools/breach_checker.py <wordlist> [flags]`.
