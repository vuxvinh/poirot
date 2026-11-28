<a id="phase-8-—-target-resume-card"></a>

# Giai đoạn 8 — Thẻ thông tin khi quay lại một mục tiêu

Khi người dùng quay lại mục tiêu đã kiểm thử, ứng dụng đọc những tệp mà phiên trước để lại. Không gọi mô hình để viết tóm tắt và không tạo thêm kho lưu trữ.

<a id="what-the-card-is-allowed-to-say"></a>

## Thẻ được phép kết luận những gì?

Chỉ hiển thị dữ kiện thực sự có trong hệ thống:

- Bản ghi mục tiêu có tên, tên miền và các mẫu phạm vi.
- `sessions()` trả các ID phiên của tên miền, sắp xếp theo tên. Vì ID bắt đầu bằng thời gian, ID cuối là tên mới nhất; thứ tự này không thể hiện mức độ quan trọng.
- `status()` là bản ghi của một lần chạy duy nhất, gồm trạng thái, mục tiêu và ID phiên. Các phiên khác không có trạng thái riêng được lưu. Khi không biết, thẻ phải ghi “không xác định” thay vì đoán.
- `session_context` có các bước đã hoàn thành, số phát hiện và `saved_at`.
- Sự kiện, phát hiện, tham chiếu bằng chứng, `validation_status` và `evidence_verify` đều mô tả một phiên cụ thể.

Không có dữ kiện thì không hiển thị như đã có: chưa có tổng hợp phát hiện trên toàn mục tiêu, kết luận phạm vi được lưu lâu dài, hành động tiếp theo hoặc điểm rủi ro. Cũng không được khẳng định mục tiêu an toàn; chỉ nói phiên đã hoàn thành khi trạng thái của chính phiên là `completed`.

Lời giải thích phạm vi chỉ xuất hiện sau khi người dùng chọn Validate trong lần truy cập hiện tại. Mẫu phạm vi được lưu lâu dài nhưng lời giải thích thì không. Đổi mẫu khiến lời giải thích trước đó không còn phù hợp, và thẻ dùng cách diễn đạt của Giai đoạn 7 để nói rõ điều đó.

<a id="meaningful-activity"></a>

## Hoạt động gần nhất có ý nghĩa

Lấy dòng nhật ký cuối thuộc một trong các loại `tool_call`, `tool_result`, `finding`, `bump` hoặc `finish`. Bỏ qua `loop_warn` và `loop_break`. Thẻ chỉ hiển thị nhãn và thời gian; không hiển thị nội dung ghi chú hoặc đầu ra công cụ.

<a id="resume"></a>

## Điều kiện tiếp tục phiên

Chỉ cho tiếp tục sau khi người dùng đã chọn phiên, biết trạng thái lần chạy của bộ máy xử lý và không có công việc ở trạng thái `starting`, `running` hay `stopping`. Phiên đã hoàn thành hoặc thất bại vẫn có thể tiếp tục vì lớp điều khiển cho phép.

Thẻ nêu rõ ID phiên. Mở lại ứng dụng không tự tiếp tục công việc. Nút “Hiển thị phiên này” chỉ chọn ID để tải hoạt động và phát hiện bên dưới; nó không bắt đầu kiểm thử.

<a id="tests"></a>

## Kiểm thử

Dữ liệu mô phỏng tạo một phiên được lưu từ ngày trước và một phiên cũ hơn cạnh nó. Giao diện điều khiển trả đúng thời gian lưu, các bước đã hoàn thành, số phát hiện và không trả bí mật trong bộ nhớ làm việc.

Các bài kiểm thử view-model bao gồm: chưa có lịch sử; hai phiên; phiên mới nhất chưa được chọn; mục tiêu khác đang chạy; xác minh thuộc phát hiện khác; thiếu kết quả kiểm tra toàn vẹn; và quy tắc xác định hoạt động có ý nghĩa.

Bản gốc ghi nhận **925 bài đạt**. Chưa kiểm thử thao tác tự động qua webview.

<a id="review"></a>

## Kết quả rà soát

Đợt rà soát độc lập chấp nhận thẻ vì nó không tự tuyên bố mục tiêu an toàn hoặc đã xác minh, không tự tiếp tục phiên, không bịa trạng thái cho các phiên ngoài bản ghi lần chạy và không đưa nội dung quan sát lên thẻ.

<a id="limitations"></a>

## Giới hạn hiện tại

Lịch sử được xem theo từng phiên, không cộng phát hiện của tất cả các phiên. Thẻ hiển thị phiên đã chọn hoặc ID mới nhất khi chưa chọn gì, và nói rõ đang dùng cách nào. Các manh mối bị loại và báo cáo chưa có trên thẻ.

<a id="next"></a>

## Bước tiếp theo

Kế hoạch tiếp theo là tích lũy thông tin qua nhiều phiên: đưa manh mối, mẫu kỹ thuật và ghi chú trở lại khi tiếp tục. Tại thời điểm bản gốc được viết, phần này chưa bắt đầu.
