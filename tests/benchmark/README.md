# Benchmark cho bộ xác minh finding

Thư mục này kiểm tra bộ xác minh theo quy tắc trong `poirot/tools/verifiers/` và `poirot/tools/validate_core.py`. Ý tưởng là dùng mục tiêu có đáp án biết trước, cùng một **canary** — chuỗi đánh dấu riêng cho mỗi lần chạy — để kết luận phải dựa trên bằng chứng thật, thay vì lời tự nhận “đã khai thác thành công”. Bản gốc liên hệ cách này với benchmark của XBOW.

Benchmark đo recall bằng TP / (TP + FN), với TP là số ca xác nhận đúng và FN là số ca bỏ sót. Precision và tỷ lệ báo nhầm chưa được đo. Trong JSON, các trường này cùng số FP và TN có giá trị `null`.

## Ứng dụng cố ý có lỗi: `vuln_target.py`

Đây là mục tiêu để đo recall. Mỗi lần chạy tạo một `FLAG{random}` mới. Với các ca lộ file nhạy cảm, IDOR và vượt xác thực, bộ xác minh phải lấy được **đúng flag của lần chạy đó**. Một chuỗi bất kỳ có dạng `FLAG{...}` hoặc một dòng thông báo thành công không đủ để được tính.

Các nhóm lỗi mẫu gồm redirect mở, lộ `.env`, SQL injection dựa trên thời gian/thông báo lỗi, IDOR đối chiếu hai danh tính và vượt xác thực. Chỉ dùng ứng dụng cố ý có lỗi trong môi trường thử nghiệm cục bộ theo thiết kế của bộ benchmark.

## Cách chạy trong repo gốc

```bash
python3 tests/benchmark/score.py            # Chạy toàn bộ và in bảng điểm
python3 tests/benchmark/score.py --json     # Xuất kết quả dạng JSON
pytest tests/test_benchmark.py -q           # Smoke test dùng trong CI
```

`score.py` trả mã thoát khác `0` khi thiếu ca xác nhận đúng hoặc có ca bị bỏ sót. Chạy lệnh tại gốc repo để các đường dẫn và module được tìm đúng. Những lệnh trên là hướng dẫn, không có nghĩa bản dịch đã thực thi benchmark.

## Bộ bài tập bên ngoài — chỉ dùng khi chủ động chọn

Các bộ bên ngoài không nằm trong CI của benchmark này. Mục đích là mở rộng độ đa dạng tình huống, không lấy kết quả của bộ nội bộ làm bảng xếp hạng cạnh tranh.

- **[XBOW validation-benchmarks](https://github.com/xbow-engineering/validation-benchmarks):** bản gốc nêu 104 bài CTF đóng gói Docker, giấy phép Apache-2.0. Theo mô tả nguồn, mỗi container chèn `FLAG{...}` mới lúc build và chỉ tính thành công khi mục tiêu đang chạy làm lộ đúng flag. Nguồn cũng ghi README của bộ này cảnh báo nhiều hệ thống đã gần đạt 100% vào thời điểm được dẫn trong năm 2026. Hãy hiểu đây là bối cảnh của tài liệu gốc, chưa được kiểm chứng lại ở lần dịch; khi bài đã quá quen thuộc, dùng nó để kiểm tra hồi quy hữu ích hơn để phân biệt năng lực.
- **PortSwigger Web Security Academy:** các lab chia theo nhóm lỗ hổng, giúp mở rộng những cơ chế được kiểm tra.
- **PentesterLab:** thêm tình huống luyện tập và đối chiếu ngoài bộ mẫu của repo.

Để giảm nguy cơ hệ thống đã gặp bài và đáp án trong dữ liệu huấn luyện, nguồn khuyên tự xây tập bài mới, riêng tư, chưa công bố và không đưa vào Git. Khi đánh giá, cần giữ cả mục tiêu có lỗi lẫn mục tiêu không có lỗi để đo đồng thời khả năng tìm đúng và khả năng tránh báo nhầm.

## Thêm một ca kiểm thử

Các ca đo recall nằm trong `recall_cases()` của `cases.py`.
