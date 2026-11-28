---
description: "Học từ kết quả hunt memory của bạn để chấm và xếp ưu tiên lead. Cú pháp: /oracle train, /oracle rank <target>, /oracle score --class idor --url <u> hoặc /oracle eval."
---

# /oracle

Oracle trong lệnh này là **bộ chấm ưu tiên học từ lịch sử**, không phải oracle giá DeFi. Nó đọc kết quả confirmed/rejected/false_positive, tiền thưởng, severity, nhóm lỗi, endpoint và công nghệ để ước lượng manh mối nào đáng điều tra trước.

## Cách dùng

```
/oracle train                 # Học từ lịch sử, lưu model và in đánh giá.
/oracle eval                  # Đánh giá leave-one-out so với baseline, không lưu model.
/oracle rank target.com       # Chấm và xếp các lead chưa xử lý của target.
/oracle score --class idor --url https://api.t.com/v1/o?id=9 --severity high
```

Gọi trực tiếp:

```bash
poirot/tools/oracle.py train
poirot/tools/oracle.py rank target.com --top 20
poirot/tools/oracle.py score --class open-redirect --url https://t.com/go?next=/x --json
```

## Dữ liệu học

Đặc trưng gồm nhóm lỗi, severity, hình dạng endpoint (ID số, từ api/admin/graphql/upload/oauth, độ sâu path, host), tag và công nghệ từ patterns.jsonl. `confirmed` là nhãn dương; `rejected`/`false_positive` là âm; kết quả chưa rõ được bỏ khỏi tập học.

## Mô hình và giai đoạn ít dữ liệu

Vì lịch sử cá nhân thường nhỏ, nguồn dùng **Naive Bayes có làm trơn, chấm theo log-odds**. Mô hình dùng thư viện chuẩn, kết quả xác định và giải thích được đặc trưng nào đẩy điểm lên/xuống. Khi mới dùng, trộn một prior dựa trên kinh nghiệm ưu tiên nhóm lỗi; ảnh hưởng prior giảm khi dữ liệu thật tăng, thể hiện qua trạng thái `prior → blended → learned`.

Xác suất là ước lượng theo lịch sử, không bảo đảm lead có lỗi hoặc tiền thưởng. Dữ liệu ít/khác chương trình có thể khiến điểm kém phù hợp; xem đánh giá trước khi tin thứ tự.

## So với ưu tiên regex

Regex cho mọi chương trình cùng quy tắc. Oracle có thể học rằng một nhóm thường bị duplicate ở chương trình này nhưng chuỗi khác có kết quả tốt ở chương trình kia, nếu lịch sử chứa đủ thông tin. `oracle eval` dùng leave-one-out cross-validation và so với hai mốc: heuristic prior và lớp chiếm đa số, để xem có cải thiện trên chính dữ liệu của bạn không.

## Kết quả và tệp lưu

`rank` in xác suất, giá trị kỳ vọng (`P × tiền thưởng trung bình lịch sử của nhóm`) và đặc trưng ảnh hưởng lớn. `score` giải thích một lead giả định. `train` ghi `oracle_model.json` vào memory dir. Việc xếp hạng chỉ đọc lead board, không tự đổi trạng thái manh mối.
