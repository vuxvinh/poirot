<a id="browser-js-request-signing-workflow-reference"></a>

# Quy trình phân tích chữ ký JavaScript trong trình duyệt

Tài liệu bổ sung cho client-reverse, dùng khi vướng cơ chế tạo chữ ký, luồng token/cookie, worker/wasm, chống bot hoặc khác biệt giữa trình duyệt với script cục bộ. Đích cuối là gửi lại một yêu cầu bên ngoài ứng dụng rồi kiểm tra quyền và logic của API.

<a id="mission-stay-on-the-staged-spine"></a>

## Bám đúng các giai đoạn

Tiếp nhận mục tiêu → thu bằng chứng → locate → recover → runtime → validation → replay. Chỉ chuyển bước khi có bằng chứng. Thấy từ sign chưa có nghĩa đã tìm được nơi ghi giá trị đó.

<a id="intake-contract"></a>

## Ghi rõ đầu vào công việc

Trước khi mở Sources, ghi: trang/endpoint; yêu cầu và trường/cookie/thông điệp đích; thao tác kích hoạt; lỗi hiện tại như 401/403 hoặc body mã hóa; bằng chứng đã có; API muốn tiếp cận; giới hạn phạm vi, tốc độ và chống bot. Phân biệt yêu cầu đã bắt thật với yêu cầu mới đoán, và xác định đang thiếu vị trí ghi, khả năng đọc mã hay bằng chứng về độ mới.

<a id="evidence-rule-do-this-before-any-reversing"></a>

## Thu bằng chứng trước khi dịch ngược

Gửi lại nguyên yêu cầu: thành công thì chưa cần đảo ngược. Gửi lại sau 5 phút để xem thời hạn. Đổi một trường nhưng giữ chữ ký để xem chữ ký có bảo vệ trường đó không. Chỉ khi thay đổi làm bị từ chối mới cần đi tiếp vào locate.

Lưu chuỗi bằng chứng lâu dài: yêu cầu mẫu, nơi giá trị được ghi, các yêu cầu nguồn trước đó, ghi chú môi trường chạy và điều kiện để gửi lại.

<a id="boundary-model"></a>

## Lần ngược bốn tầng

**Writer:** ghi cuối vào body/header/query/cookie/WebSocket. **Builder:** ký, mã hóa, tuần tự hóa hoặc chuẩn hóa. **Entry:** thao tác UI, sự kiện, callback hoặc phản hồi khởi động chuỗi. **Source:** phản hồi trước, storage, cookie, trạng thái trình duyệt, `Date.now()`, số ngẫu nhiên hoặc dữ liệu người dùng.

Bắt đầu ở nơi dữ liệu đi vào yêu cầu rồi lần ngược. Nếu nguồn phụ thuộc yêu cầu trước, mở rộng chuỗi đó. Nếu có nhánh bình thường và nhánh chống rủi ro, ghi riêng chúng.

<a id="stage-selection"></a>

## Chọn giai đoạn theo trở ngại thực tế

<a id="locate"></a>

### Locate — tìm nơi tạo và ghi giá trị

Xác định yêu cầu thật, nơi ghi, thao tác kích hoạt và trạng thái nguồn. Dùng XHR/fetch breakpoint theo đường dẫn, đi ngược call stack, tìm tên trường bằng Ctrl+Shift+F, pretty-print và event breakpoint của thao tác click. Dừng bước này khi đã biết đường đi và vướng mắc còn lại là mã bị che hoặc môi trường chạy.

<a id="recover"></a>

### Recover — làm rõ phần mã cần thiết

Chỉ xử lý lớp đang cản: webpack bootstrap, worker, wasm loader, dispatcher, bảng chuỗi, hàm trung gian hoặc JSVMP. Dừng ngay khi có hàm ký đọc được hoặc gọi được. Ưu tiên ghi cặp `sign(input)->output` hoặc dùng hàm sẵn có thay vì viết lại toán mật mã.

<a id="runtime"></a>

### Runtime — tìm điểm khác biệt đầu tiên

Khi đã rõ ranh giới và mã, xác định khác biệt đầu tiên giữa trình duyệt với bản chạy cục bộ: thiếu đối tượng, thiếu trạng thái, chống debug, nguồn không ổn định hay nhánh xử lý rủi ro. Chỉ bổ sung phụ thuộc môi trường tối thiểu cần thiết.

<a id="validation"></a>

### Validation — đối chiếu các mốc trung gian

So sánh body trước ký, bộ đầu vào, chữ ký, body mã hóa, header và thay đổi cookie/storage. Chú ý thứ tự khóa/khoảng trắng JSON và thứ tự nối trường. Đối chiếu chuỗi trước hash, không chỉ hash cuối.

<a id="replay"></a>

### Replay — tạo yêu cầu nền có thể thay đổi

Chỉ bắt đầu fuzz khi giải thích được nơi ghi chữ ký, hằng số, dữ liệu từ phiên/yêu cầu trước, tác động của thứ tự điều hướng và trường nào thay được.

<a id="input-classification-the-decision-that-gates-everything"></a>

## Phân loại từng đầu vào

timestamp tạo mới theo yêu cầu và kiểm tra thời hạn; nonce/requestId tạo mới và kiểm tra tính duy nhất; deviceId/uuid thường giữ cố định trong phiên; body/path là trường muốn thay để kiểm tra API; secret key cần lấy nếu ghi cứng trong JS/APK. Nếu secret ở máy chủ và không gọi được hàm ký, xem liệu chỉ gửi nguyên yêu cầu được hay chữ ký bỏ sót body/path hoặc không hết hạn.

<a id="topic-routing-inside-the-browser-branch"></a>

## Chọn hướng xử lý trong trình duyệt

| Trở ngại | Trọng tâm |
|---|---|
| sign/token/header động/trường mã hóa | Tìm đầu vào cơ chế ký và quan sát nơi ghi. |
| worker/wasm/webpack/loader callback | Theo cầu nối giữa các phần mã, chỉ xử lý lớp cần thiết. |
| debugger lặp, đổi nhánh, hasDebug | Chẩn đoán chống debug và điều kiện lúc chạy. |
| Cookie qua nhiều bước, WebSocket, protobuf, SSE, ack/renewal | Theo giao thức và chuỗi trạng thái. |
| Thiếu trạng thái trình duyệt khi chạy cục bộ | Mô phỏng tối thiểu hoặc dùng trình duyệt headless làm cầu nối. |

<a id="tool-order"></a>

## Thứ tự công cụ

DevTools/Burp/mitmproxy để bắt yêu cầu và nguồn kích hoạt; Sources cùng console hook để lần ranh giới và ghi đầu vào/đầu ra; cuối cùng Python requests hoặc cầu nối headless để gửi lại và kiểm thử. Không cần công cụ MCP riêng.

<a id="handoff-discipline"></a>

## Ghi nhận khi chuyển giai đoạn

Mỗi lần đổi bước, lưu thẻ ngắn gồm From, To, Proven, Open và Invalidated: bước cũ/mới, những gì đã chứng minh, câu hỏi còn mở và giả định không còn đúng. Không chuyển suy đoán thành dữ kiện trong lần bàn giao.

<a id="replay-exit-criteria"></a>

## Khi nào hoàn tất phần phân tích chữ ký?

Khi gửi lại được một yêu cầu ký bên ngoài client, chuyển ngay sang kiểm tra IDOR, quyền, mass assignment và logic nghiệp vụ của API trong web2-vuln-classes. Xác minh phát hiện bằng bộ 7 câu hỏi trước khi viết. Phân tích chữ ký là phương tiện; tác động ở API mới là điều báo cáo cần chứng minh.
