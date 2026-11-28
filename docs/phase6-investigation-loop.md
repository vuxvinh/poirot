<a id="phase-6-—-investigation-loop"></a>

# Giai đoạn 6 — Theo dõi và tiếp tục một phiên kiểm thử

Ứng dụng desktop vẫn chỉ là giao diện điều khiển mỏng: nó đọc và hiển thị dữ liệu do bộ máy kiểm thử tạo ra. Giai đoạn này nối các bản ghi sẵn có để người kiểm thử có thể rời ứng dụng rồi quay lại đúng phiên, không cần hỏi mô hình AI chuyện gì đã xảy ra.

<a id="research"></a>

## Khảo sát dữ liệu sẵn có

Bộ máy kiểm thử đã lưu các thành phần sau:

- `agent_session.json`: các bước đã hoàn thành (`completed_steps`), số bước (`step_count`), thời điểm lưu (`saved_at`) và danh sách phát hiện (`findings_log`). Mỗi phát hiện có ID, ID bằng chứng cha, công cụ, mức độ, nội dung và thời gian. Tệp này chưa lưu trạng thái xác minh, cờ loại bỏ manh mối hay hành động tiếp theo.
- `agent_trace.jsonl`: nhật ký hoạt động.
- `evidence.jsonl`: chuỗi bằng chứng từ Giai đoạn 3, có thể kiểm tra bằng `verify_chain()`.
- `validation.json`: chỉ được tạo khi có người chạy `tools/validate.py`. Vòng lặp săn lỗi không tự tạo tệp này.
- `memory/leads/<target>.jsonl`: bảng manh mối ghi cả các mục đã loại bỏ và tạm gác. Dịch vụ điều khiển chưa truy cập được bảng này.
- Báo cáo: nằm ở những tệp riêng, ngoài các bản ghi kể trên.

Những thành phần mà luồng kiểm thử do desktop khởi chạy không tạo ra, như các manh mối bị loại hoặc tệp báo cáo, chưa được bổ sung lên giao diện trong giai đoạn này.

Trước đây, desktop chỉ hiển thị trạng thái, một danh sách sự kiện đơn giản và nội dung phát hiện. Người dùng chưa thấy đã thử những gì, chuỗi bằng chứng còn nguyên vẹn không, đã có kết quả xác minh chưa, hay một sự kiện liên quan đến bằng chứng nào.

Các sản phẩm tham khảo chỉ cung cấp nguyên tắc thiết kế: mỗi lần chạy có ID rõ ràng (Replit); đã cấu hình chưa đồng nghĩa đã kiểm tra hoạt động (Vanta, Retool); mất kết nối là trạng thái bình thường (Firezone); chỉ tham chiếu bí mật thay vì hiển thị giá trị (Infisical); và các phát hiện thuộc hàng chờ gắn với mục tiêu (Escape). Atlas, MindFort, Casco, OpenHack, Tolmo, Veria Labs, Variance, Superlog và Sentient OS không có đủ thông tin công khai hữu ích nên không làm thay đổi thiết kế.

<a id="what-was-added"></a>

## Những chức năng được bổ sung

Ba thao tác điều khiển chỉ đọc được thêm vào trên Unix socket đang có:

| Thao tác | Nguồn dữ liệu | Nội dung trả về |
|---|---|---|
| `session_context` | `agent_session.json` của phiên thuộc quyền quản lý | `saved_at`, `step_count`, `completed_steps`, `findings_recorded`. Không trả bộ nhớ làm việc hay nội dung quan sát. |
| `evidence_verify` | `EvidenceStore.verify_chain()` có sẵn | `ok`, `count` và mã lỗi. Không trả giá trị hash và không ghi dữ liệu. |
| `validation_status` | `validation.json` của chính phiên đó, nếu có | `status`, `finding_id`, kết quả đạt/không đạt của các bước kiểm tra và `rejection_count`. Không trả PoC, ghi chú hay lời giải thích lý do bị loại. |

`events()` bổ sung trường `detail` ngắn cho ghi chú của người điều khiển, dòng phát hiện hoặc dấu kết thúc. Bản xem trước đầu ra công cụ không được đưa vào dòng thời gian.

Desktop được bổ sung:

- Câu mô tả cho từng trạng thái thực tế của bộ máy xử lý. Trạng thái không nhận diện được vẫn là `unknown`.
- Danh sách “phiên kiểm thử đang ở đâu”, chỉ tổng hợp từ bản ghi sẵn có, không đề xuất bước tiếp theo.
- Điều kiện cho phép tiếp tục: phiên này không đang khởi chạy, chạy hoặc dừng; đồng thời không có phiên kiểm thử khác đang chạy.
- Nhãn hoạt động như `Called recon`, `Operator note`, `Finding recorded`. Chọn ID bằng chứng trên một dòng sẽ mở bản ghi đã lưu.
- Danh sách phát hiện và bằng chứng cùng mở đến một bản ghi. Màn hình hiển thị ID, loại, công cụ, trạng thái, liên kết đến phát hiện, liên kết cha và nội dung quan sát. Không hiển thị phần thân yêu cầu/phản hồi và không cho sửa bản ghi.
- Trạng thái thiếu dữ liệu được nói rõ: chưa có xác minh là “chưa có”, thiếu bằng chứng là “không có sẵn”, chuỗi rỗng là “chưa ghi nhận bằng chứng”, không được gọi là “nguyên vẹn”.

Không chấp nhận thư mục phiên hoặc các tệp đọc qua những thao tác này nếu chúng là symlink — liên kết tượng trưng có thể trỏ sang nơi khác. Điều này ngăn việc đổi đường dẫn đọc bằng một liên kết.

<a id="what-was-reused"></a>

## Những phần được sử dụng lại

Kiểm tra phạm vi, bắt đầu, dừng, gửi chỉ dẫn điều chỉnh, tiếp tục và khóa chỉ cho một phiên kiểm thử chạy vẫn giữ hành vi của Giai đoạn 4. Thu thập bằng chứng và chuỗi hash giữ hành vi của Giai đoạn 3. Desktop vẫn không import trực tiếp bộ máy kiểm thử.

<a id="tests"></a>

## Kiểm thử

`tests/test_investigation_loop.py` kiểm tra luồng kết nối bằng dữ liệu mô phỏng tại máy, không dùng mục tiêu thật:

- Kiểm tra phạm vi → bắt đầu → hoạt động → phát hiện → bằng chứng → kiểm tra chuỗi → trạng thái xác minh.
- Bí mật trong header của yêu cầu được che trong bản ghi bằng chứng.
- Chuỗi PoC trong tệp xác minh không bị trả về giao diện.
- Bỏ qua dòng nhật ký sai định dạng.
- Thiếu ID bằng chứng, thiếu tệp xác minh hoặc không đọc được tệp phiên đều tạo lỗi rõ ràng.
- Dòng bằng chứng bị sửa làm kiểm tra chuỗi thất bại.
- Phiên hoàn thành hoặc thất bại vẫn giữ ID để xem lại; tiếp tục cũng giữ ID đó.
- Từ chối lệnh tiếp tục thứ hai khi đã có lần chạy đang hoạt động.
- Từ chối tệp xác minh hoặc thư mục phiên là symlink.
- Tóm tắt tiếp tục không có trường gợi ý bước tiếp theo, và không cho tiếp tục khi có lần chạy khác.

Theo bản gốc, toàn bộ bộ kiểm thử sau khi sửa các vấn đề rà soát có **923 bài đạt**. Chưa có kiểm thử tự động thao tác qua webview; bằng chứng kiểm thử hiện nằm ở giao diện điều khiển mà UI gọi đến.

<a id="review"></a>

## Kết quả rà soát

Đợt rà soát độc lập phát hiện ba vấn đề và cả ba đã được sửa:

- Symlink có thể khiến đường dẫn phiên thoát khỏi cây thư mục recon.
- Lý do từ chối dạng văn bản tự do có thể đưa PoC lên giao diện.
- Dòng mô tả có thể nói được phép tiếp tục dù phiên của mục tiêu khác đang chạy.

<a id="limitations"></a>

## Giới hạn hiện tại

Vòng lặp săn lỗi chưa ghi `validation.json`. Cho đến khi có người chạy công cụ xác minh, giao diện phải nói rõ chưa có kết quả. Các manh mối đã loại bỏ và tệp báo cáo chưa có trên màn hình này. `completed_steps` chỉ ghi các bước đã kiểm thử; không có câu chuyện do AI tự tổng hợp hay đề xuất hành động tiếp theo. Chưa ký mã ứng dụng và chưa có trình điều khiển webview để kiểm thử thao tác.

<a id="next"></a>

## Bước tiếp theo

Kế hoạch Giai đoạn 7 là cải thiện cách giao diện giải thích hoạt động: đã làm gì, vì sao, có trong phạm vi không, kết quả và bằng chứng nằm đâu. Giai đoạn đó dùng các liên kết vừa bổ sung, chưa triển khai bộ nhớ dài hạn, cộng tác hay đồng bộ đám mây.
