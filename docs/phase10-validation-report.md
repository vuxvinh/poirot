<a id="phase-10-—-validation-and-report-workflow"></a>

# Giai đoạn 10 — Quy trình xác minh và viết báo cáo

Một phát hiện vẫn được coi là quan sát cho đến khi công cụ xác minh hiện có tạo `validation.json`. Báo cáo là tệp Markdown tại máy được dựng từ các bản ghi đó. Xuất tệp báo cáo không đồng nghĩa với gửi báo cáo lên nền tảng.

<a id="what-already-existed"></a>

## Những thành phần đã có trước đó

`poirot/tools/validate.py` là công cụ xác minh có tương tác với người dùng. Nó ghi `validation.json` gồm:

- Trạng thái: chỉ là `validated_finding` khi vượt qua đủ bốn bước kiểm tra; trường hợp khác là `scanner_hit`.
- Bốn kết quả kiểm tra: `is_real`, `in_scope`, `exploitable` và `not_duplicate`.
- ID phát hiện và, nếu có, phần mô tả tái hiện cùng tác động.

Công cụ còn có mẫu báo cáo với các dòng CVSS và tác động chờ điền. Desktop không gọi mẫu đó vì các giá trị giữ chỗ có thể bị hiểu nhầm thành dữ kiện đã ghi nhận.

Mỗi phát hiện vốn đã có ID, tóm tắt, nhãn mức độ và có thể có ID bằng chứng cha. Cơ chế bằng chứng và chuỗi hash không thay đổi.

<a id="what-the-desktop-does"></a>

## Desktop thực hiện những gì?

Khi mở một phát hiện, ứng dụng gọi `finding_detail` và `report_draft`. Giao diện tách riêng:

- Phát hiện đã được quan sát.
- Có hay không có bằng chứng kèm theo.
- Tình trạng liên kết nguồn gốc bằng chứng.
- Tệp xác minh của phiên có đúng ID phát hiện này, thuộc phát hiện khác hay chưa tồn tại.
- Trạng thái xác minh thực sự được ghi, không coi một kết quả từng phần là kết luận phát hiện hợp lệ.

`validation_history` liệt kê mọi phiên của mục tiêu có tệp xác minh ghi đúng ID phát hiện này. Nếu các trạng thái khác nhau, giữ cả hai và nói rõ chúng bất đồng. Phiên hiện tại không mượn tệp xác minh của phiên khác để coi như của mình.

Tiêu đề, tóm tắt, bước tái hiện, tác động và cách sửa do người điều khiển nhập được lưu ở `report-drafts/<finding id>/operator.json`. Việc lưu không sửa nhật ký phát hiện, nhật ký bằng chứng hoặc `validation.json`. Trường còn trống hiển thị `[Operator input required]` trong bản Markdown; mô hình không tự điền.

Khi xuất, hệ thống che thông tin nhạy cảm rồi quét lại trước khi ghi `report.md` vào cùng thư mục. Nếu vẫn còn bearer token, khóa riêng, thông tin đăng nhập trong URL hoặc chuỗi truy vấn, thao tác xuất bị từ chối.

Tệp ghi rõ chưa được gửi. Các cảnh báo gồm: thiếu tóm tắt, thiếu liên kết nguồn gốc bằng chứng, chuỗi kiểm tra lỗi, thiếu xác minh hoặc xác minh thuộc phát hiện khác. Cảnh báo không chặn xuất, nhưng bản nháp cũng không được tự gắn nhãn “sẵn sàng gửi”.

<a id="tests"></a>

## Kiểm thử

Bản gốc ghi nhận **945 bài đạt**, bao gồm:

- Luồng từ phát hiện đến báo cáo.
- Không gắn xác minh của phát hiện khác vào phát hiện đang xem.
- Hiển thị các kết quả xác minh bất đồng.
- Từ chối xuất khi còn bí mật.
- Không có thao tác gửi lên nền tảng.
- Chặn truy cập mục tiêu khác qua phiên hiện tại.
- Thư mục bản nháp là symlink không thể chuyển hướng nơi ghi tệp.

<a id="review"></a>

## Kết quả rà soát

Đợt rà soát độc lập chấp nhận quy trình: xác minh gắn với ID phát hiện, nội dung do người điều khiển nhập chỉ nằm trong thư mục bản nháp, tệp xuất nói rõ chưa gửi, và chuỗi bằng chứng bị lỗi tạo cảnh báo.

<a id="limitations"></a>

## Giới hạn hiện tại

Vòng lặp săn lỗi vẫn không tự chạy công cụ xác minh. Trước khi có người chạy, giao diện nói chưa có xác minh. Chỉ đưa bước tái hiện vào báo cáo nếu `validation.json` hoặc ghi chú của người điều khiển đã có nội dung đó, và phải che thông tin nhạy cảm trước. Chưa có chức năng gửi báo cáo lên nền tảng.

<a id="next"></a>

## Bước tiếp theo

Các hạng mục tiếp theo trong kế hoạch là thử nghiệm với người dùng, rà soát bảo mật trước phát hành và ký ứng dụng macOS. Tại thời điểm bản gốc được viết, chưa hạng mục nào bắt đầu.
