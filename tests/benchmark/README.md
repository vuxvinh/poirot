# Benchmark cho bộ xác minh finding

Thư mục này kiểm tra bộ xác minh theo quy tắc trong `tools/verifiers/` và `poirot/tools/validate_core.py`. Ý tưởng là dùng mục tiêu có đáp án biết trước, cùng một **canary** — chuỗi đánh dấu riêng cho mỗi lần chạy — để kết luận phải dựa trên bằng chứng thật, thay vì lời tự nhận “đã khai thác thành công”. Bản gốc liên hệ cách này với benchmark của XBOW.

Đây là bộ kiểm tra hồi quy của repo: giúp phát hiện khi một thay đổi làm bỏ sót lỗi mẫu hoặc xác nhận nhầm trên ứng dụng đã sửa. Kết quả tốt trên bộ này chưa chứng minh công cụ tìm được mọi loại lỗi ngoài thực tế.

## Các chỉ số được đo

| Chỉ số | Mục tiêu của bộ test | Cách hiểu |
|---|---|---|
| `recall` | `1.0` | Xác nhận được toàn bộ lỗi thật trong tập ca mẫu; không bỏ sót ca nào |
| `precision` | `1.0` | Các kết luận xác nhận trong tập ca mẫu đều đúng |
| `fp_rate` / số `FP` | `0` | Không báo nhầm trên mục tiêu đã sửa; không cho finding thiếu bằng chứng qua cổng báo cáo |

`TP` là xác nhận đúng lỗi thật; `FN` là bỏ sót lỗi thật; `FP` là báo nhầm; `TN` là bác bỏ đúng ca không còn lỗi. Các giá trị trên là **mục tiêu kiểm thử**, không phải kết quả đã chạy trong bản dịch này.

## Hai loại mục tiêu

### Ứng dụng cố ý có lỗi: `vuln_target.py`

Đây là mục tiêu để đo recall. Mỗi lần chạy tạo một `FLAG{random}` mới. Với các ca lộ file nhạy cảm, IDOR và vượt xác thực, bộ xác minh phải lấy được **đúng flag của lần chạy đó**. Một chuỗi bất kỳ có dạng `FLAG{...}` hoặc một dòng thông báo thành công không đủ để được tính.

Các nhóm lỗi mẫu gồm redirect mở, lộ `.env`, SQL injection dựa trên thời gian/thông báo lỗi, IDOR đối chiếu hai danh tính và vượt xác thực. Chỉ dùng ứng dụng cố ý có lỗi trong môi trường thử nghiệm cục bộ theo thiết kế của bộ benchmark.

### Demo đã sửa: `demo/app.py`

Demo đi kèm repo đã được nguồn mô tả là sửa cả sáu lỗi của bài hướng dẫn. Vì vậy nó là mục tiêu kiểm tra precision và kết quả âm đúng: bộ xác minh không được kết luận những lỗi mẫu đó vẫn tồn tại.

`demo.py` khởi động demo và kiểm tra yêu cầu này. Nếu một bản sửa sau làm lỗi cũ quay lại, hoặc làm bộ xác minh chấp nhận một dấu hiệu không đủ bằng chứng, test phải báo thất bại.

Các đường dẫn mã ở đây theo bố trí repo gốc. Thư mục `vietnamese/tests` là bản phục vụ đọc hiểu, chỉ dịch phần giải thích; mã công cụ và các thư mục bị loại trừ ở các yêu cầu trước không được sao chép đầy đủ vào `vietnamese`.

## Cách chạy trong repo gốc

```bash
python3 tests/benchmark/score.py            # Chạy toàn bộ và in bảng điểm
python3 tests/benchmark/score.py --json     # Xuất kết quả dạng JSON
python3 tests/benchmark/demo.py             # Kiểm tra demo đi kèm vẫn được gia cố
pytest tests/test_benchmark.py -q           # Smoke test dùng trong CI
```

`score.py` trả mã thoát khác `0` khi có báo nhầm hoặc recall nhỏ hơn `1`. Chạy lệnh tại gốc repo để các đường dẫn và module được tìm đúng. Những lệnh trên là hướng dẫn, không có nghĩa bản dịch đã thực thi benchmark.

## Bộ bài tập bên ngoài — chỉ dùng khi chủ động chọn

Các bộ bên ngoài không nằm trong CI của benchmark này. Mục đích là mở rộng độ đa dạng tình huống, không lấy kết quả của bộ nội bộ làm bảng xếp hạng cạnh tranh.

- **[XBOW validation-benchmarks](https://github.com/xbow-engineering/validation-benchmarks):** bản gốc nêu 104 bài CTF đóng gói Docker, giấy phép Apache-2.0. Theo mô tả nguồn, mỗi container chèn `FLAG{...}` mới lúc build và chỉ tính thành công khi mục tiêu đang chạy làm lộ đúng flag. Nguồn cũng ghi README của bộ này cảnh báo nhiều hệ thống đã gần đạt 100% vào thời điểm được dẫn trong năm 2026. Hãy hiểu đây là bối cảnh của tài liệu gốc, chưa được kiểm chứng lại ở lần dịch; khi bài đã quá quen thuộc, dùng nó để kiểm tra hồi quy hữu ích hơn để phân biệt năng lực.
- **PortSwigger Web Security Academy:** các lab chia theo nhóm lỗ hổng, giúp mở rộng những cơ chế được kiểm tra.
- **PentesterLab:** thêm tình huống luyện tập và đối chiếu ngoài bộ mẫu của repo.

Để giảm nguy cơ hệ thống đã gặp bài và đáp án trong dữ liệu huấn luyện, nguồn khuyên tự xây tập bài mới, riêng tư, chưa công bố và không đưa vào Git. Khi đánh giá, cần giữ cả mục tiêu có lỗi lẫn mục tiêu không có lỗi để đo đồng thời khả năng tìm đúng và khả năng tránh báo nhầm.

## Thêm một ca kiểm thử

Sửa `cases.py`, rồi chọn đúng nhóm:

1. Thêm vào `recall_cases()` nếu mục tiêu có lỗi và bộ xác minh **phải xác nhận**.
2. Thêm vào `precision_cases()` nếu mục tiêu đã gia cố và bộ xác minh **không được xác nhận**.
3. Nếu ca đo recall cần chứng minh đã đọc được nội dung bí mật, dùng biến `flag` riêng của lần chạy làm đáp án đối chiếu. Không dùng một chuỗi cố định mà kết quả giả cũng có thể đoán được.

Mỗi ca cần mô tả finding đầu vào và kết luận mong đợi đủ rõ để khi test thất bại, người đọc biết hệ thống đang bỏ sót lỗi thật hay báo nhầm trên mục tiêu an toàn trong tình huống đó.
