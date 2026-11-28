<a id="phase-7-—-trust-ux"></a>

# Giai đoạn 7 — Hiển thị thông tin để người dùng hiểu và tin đúng mức

“Tin cậy” ở đây nghĩa là giao diện nói đúng những gì bộ máy kiểm thử đã ghi nhận và nói rõ khi chưa đủ thông tin. Giai đoạn này không thêm thao tác điều khiển mới. Desktop vẫn không được tự quyết định phạm vi, phê duyệt hành động hoặc sửa bằng chứng.

<a id="what-a-hunter-can-now-read"></a>

## Người kiểm thử nhìn thấy những thông tin gì?

**Trước khi bắt đầu:** bảng phạm vi nói rõ bộ máy xử lý chưa giải thích mục tiêu, hoặc hiển thị nguyên lời giải thích cùng thời điểm nhận được. Khi lưu các mẫu phạm vi mới, lời giải thích cũ bị xóa. Checklist chỉ ghi `engine: in scope` khi trường `in_scope` trong lời giải thích là đúng. Một nhà cung cấp “đã cấu hình, chưa xác minh” không được hiển thị màu xanh như đã hoạt động. Chỉ nhà cung cấp cục bộ được giao diện điều khiển báo là sẵn sàng mới được đánh dấu đã kiểm tra. Có khóa API trong cấu hình chưa chứng minh kết nối hoạt động.

**Trong khi chạy:** tên trạng thái lấy từ bộ máy xử lý, kể cả `stopping`. Câu mô tả phải giải thích rằng nhấn dừng không khiến công việc kết thúc ngay lập tức. Đóng cửa sổ được mô tả là giữ nguyên phiên với ID hiện tại, không tạo hoặc tự tiếp tục phiên khác.

**Đối với hành động:** dòng bằng chứng dùng loại và trạng thái đã lưu. `scope_decision` có trạng thái `blocked` được diễn giải là “Bị chặn vì phạm vi. Chưa thực hiện”. `require_approval` cũng có nghĩa chưa thực hiện. Trạng thái `ok` được ghi là “Đã hoàn tất”, không được đổi thành “Đã được cho phép”. Hai kết luận này khác nhau. Dòng nhật ký chỉ mang nhãn “Bạn” khi là sự kiện `bump`; sự kiện được biết là của agent mang nhãn “Agent”; loại khác mang nhãn “Chưa xác định nguồn”.

**Đối với phát hiện và bằng chứng:** phát hiện ban đầu là “Đã quan sát”, sau đó giao diện nói rõ có bằng chứng kèm theo, bằng chứng không có sẵn hay chưa ghi liên kết. Kết quả xác minh có thể là “chưa có”, “đã ghi nhận” hoặc “thuộc phát hiện khác”. Chuỗi bằng chứng kiểm tra thất bại phải ghi “Liên kết nguồn gốc bằng chứng chưa đầy đủ”. Không trạng thái nào trong số này tự trở thành “đã xác minh”. Chuỗi hợp lệ chỉ cho biết có thể phát hiện việc dữ liệu bị sửa; người có quyền truy cập tệp vẫn có thể thay đổi tệp.

**Khi có lỗi:** mỗi mã lỗi dùng một câu cố định nêu chuyện gì xảy ra, điều gì vẫn còn đúng và có thể làm gì tiếp theo một cách an toàn. Không nối thêm nguyên chuỗi thông báo từ bộ máy xử lý. Trước khi hiển thị, ghi chú, nội dung phát hiện và quan sát đi qua lớp lọc để che bearer token và những dạng khóa phổ biến.

**Khi tiếp tục phiên:** nút tiếp tục bị vô hiệu hóa cho đến khi trạng thái phiên cho phép và không có phiên kiểm thử khác đang chạy. Giao diện nêu rõ ID phiên sẽ được tiếp tục. Kết nối lại không tự khởi động lại công việc.

<a id="review"></a>

## Kết quả rà soát

Đợt rà soát độc lập phát hiện năm lỗi diễn đạt hoặc hiển thị:

- Checklist kết luận “trong phạm vi” chỉ từ bước validation, chưa dựa đúng lời giải thích của bộ máy xử lý.
- Nội dung hoạt động chưa qua lớp lọc thông tin nhạy cảm trước khi hiển thị.
- Câu mô tả chuỗi dùng từ “không thể thay đổi”, gây hiểu nhầm về mức bảo vệ.
- Sự kiện không biết nguồn bị gán cho agent.
- Nút tiếp tục bỏ qua cờ cho biết chức năng hiện có sẵn hay không.

Các vấn đề trên đã được sửa. Đợt rà soát chấp nhận việc tách “đã cấu hình” với “đã kiểm tra hoạt động”, cách thông báo thiếu bằng chứng và cách dùng “Đã hoàn tất” thay cho “Đã được cho phép”.

<a id="tests"></a>

## Kiểm thử

Các bài kiểm thử lớp dữ liệu phục vụ giao diện, gọi là view-model, bao gồm: phạm vi chưa kiểm tra; lời giải thích đã cũ; hành động bị chặn; phát hiện chưa có bằng chứng lẫn xác minh; phân biệt sự kiện của người điều khiển, agent và nguồn chưa biết; che bearer token; và chặn tiếp tục khi có lần chạy khác.

Bản gốc ghi nhận **923 bài kiểm thử đạt**. Chưa có kiểm thử tự động nhấp qua các màn hình webview.

<a id="limitations"></a>

## Giới hạn hiện tại

Nhật ký hoạt động không tự chứa quyết định về phạm vi. Hành động bị chặn nằm trong danh sách bằng chứng vì bộ máy xử lý ghi chúng ở đó. Bộ lọc hiển thị là lớp che thông tin lần thứ hai, bổ sung cho việc che từ phía bộ máy xử lý; nó không tạo ra chính sách che dữ liệu mới. Kết quả xác minh vẫn chỉ xuất hiện khi có `validation.json`. Không bổ sung điểm số “độ tin cậy”.

<a id="next"></a>

## Bước tiếp theo

Kế hoạch tiếp theo là thẻ giúp quay lại một mục tiêu: cho biết phiên gần nhất, manh mối còn mở và những hướng đã loại bỏ, không cần gọi mô hình. Tại thời điểm bản gốc được viết, phần này chưa bắt đầu.
