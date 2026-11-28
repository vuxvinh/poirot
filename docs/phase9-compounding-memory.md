<a id="phase-9-—-compounding-memory"></a>

# Giai đoạn 9 — Tích lũy thông tin từ nhiều phiên kiểm thử

Mỗi lần đọc, hệ thống dựng lại phần lịch sử tích lũy từ các tệp phiên. Đây không phải nhật ký được ghi riêng và nội dung này chưa được đưa cho agent sử dụng.

<a id="what-can-accumulate"></a>

## Những thông tin có thể tích lũy

Chỉ lấy một trường nếu tệp phiên thực sự có lưu trường đó:

- Tên bước đã hoàn thành và các phiên có ghi bước đó.
- Phát hiện, phân biệt bằng ID. Hai phát hiện có cùng câu tóm tắt nhưng khác ID vẫn là hai mục riêng. Mục nhận diện “tóm tắt lặp lại” chỉ dẫn đến các ID liên quan, không gộp chúng.
- URL đã quan sát, nhưng chỉ khi chuỗi bằng chứng của phiên kiểm tra hợp lệ. Trước khi hiển thị, bỏ phần tên đăng nhập/mật khẩu trong URL và toàn bộ chuỗi truy vấn.
- Khác biệt giữa phiên trước và phiên mới nhất: có thêm bước hoàn thành nào hoặc bước nào không được lặp lại. Mục “không lặp lại” chỉ dẫn đến phiên từng ghi bước đó.

Phiên không ghi các trường trên sẽ không đóng góp dữ liệu. Công cụ đã cài không có nghĩa đã dùng để kiểm thử; không có phát hiện không có nghĩa đã loại trừ lỗi. Không đọc bảng manh mối vì luồng kiểm thử này không ghi bảng đó, và khóa mục tiêu của bảng cũng khác ID mục tiêu trên desktop.

<a id="what-stays-out"></a>

## Những thông tin không được đưa vào

Không sao chép bộ nhớ làm việc, nội dung quan sát, phần thân yêu cầu hay kết luận phạm vi. Phần lịch sử có `authorization: none`, tức không cấp quyền thực hiện gì.

Giao diện nói rõ: lịch sử này không cho phép mở rộng phạm vi, dùng công cụ hoặc khẳng định một lỗ hổng hiện đang tồn tại. Không thêm nội dung lịch sử vào prompt của agent.

<a id="lifecycle"></a>

## Trạng thái vòng đời của thông tin

| Trạng thái | Cách hiểu |
|---|---|
| `active` | Xuất hiện trong phiên mới nhất hoặc thuộc phép so sánh hiện tại. |
| `stale` | Lần cuối xuất hiện ở phiên cũ hơn; vẫn được giữ lại. |
| `unsupported` | Phát hiện có chuỗi bằng chứng không kiểm tra hợp lệ. Bỏ URL của nó, không trình bày URL như dữ kiện đã được xác nhận. |
| `disputed` | Cùng một ID phát hiện nhưng có hai câu tóm tắt khác nhau. Giữ cả hai để thấy sự bất đồng. |

Không có cơ chế hết hạn hay tự động xóa.

<a id="isolation"></a>

## Tách biệt giữa các mục tiêu

Đọc phiên trong thư mục tên miền của mục tiêu, áp dụng cùng các bước từ chối symlink như những thao tác đọc phiên khác. Mục tiêu thứ hai có tên miền khác sẽ nhận danh sách lịch sử trống, không dùng chung phiên của mục tiêu thứ nhất.

<a id="tests"></a>

## Kiểm thử

Bản gốc ghi nhận **935 bài đạt**. Các tình huống gồm: một phiên; dựng lại lịch sử nhiều lần; nội dung lặp nhưng không gộp ID; ID phát hiện có tóm tắt mâu thuẫn; bước đã cũ; chuỗi bằng chứng lỗi; bỏ URL chứa thông tin đăng nhập; che bearer token; chưa có lịch sử; và hai mục tiêu không chia sẻ phiên.

<a id="review"></a>

## Kết quả rà soát

Đợt rà soát độc lập yêu cầu sửa hai điểm:

- Mục “không lặp lại” từng dẫn đến một bản ghi bước hoàn thành không tồn tại trong phiên mới nhất. Nay chỉ dẫn đến phiên thực sự đã ghi bước đó.
- Dòng “chưa có hướng nào bị loại bỏ” trước đây không kiểm tra các mục lịch sử. Nay chỉ nói như vậy khi danh sách thật sự không có dòng nào ghi hướng đã loại bỏ.

<a id="limitations"></a>

## Giới hạn hiện tại

Danh sách endpoint chỉ gồm các URL đã được lưu trong bản ghi bằng chứng có chuỗi hợp lệ. Luồng này chưa có kho riêng lưu các hướng đã loại bỏ. Không tìm kiếm lịch sử theo ngữ nghĩa và không gửi lịch sử cho mô hình.

<a id="next"></a>

## Bước tiếp theo

Kế hoạch tiếp theo là quy trình xác minh và viết báo cáo. Tại thời điểm bản gốc được viết, phần đó chưa bắt đầu.
