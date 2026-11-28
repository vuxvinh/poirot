---
name: mcp-server-audit
description: "Kiểm tra bảo mật máy chủ MCP và cách công cụ được cung cấp cho AI agent. Theo dõi ba đường dữ liệu: mô tả công cụ, kết quả công cụ và tham số đi đến tài nguyên. Tập trung vào chèn chỉ dẫn, vượt phạm vi/quyền, vượt đường dẫn, chèn lệnh/SQL, SSRF, lộ bí mật, bỏ qua xác nhận, thay đổi công cụ sau phê duyệt và cấu hình truyền thông thiếu an toàn. Áp dụng cho máy chủ Python FastMCP/Node MCP SDK cùng cấu hình kết nối của Claude Desktop, Cursor, Cline, Windsurf hoặc Zed. Từ khóa: kiểm toán MCP, đầu độc công cụ, chèn chỉ dẫn, bảo mật agent."
---

<a id="mcp-server-security-audit"></a>

# Kiểm tra bảo mật máy chủ MCP

Máy chủ MCP cho AI agent khả năng thật: đọc tệp, chạy shell, truy cập mạng và gọi API. Mỗi lần gọi công cụ là một ranh giới cần kiểm soát. Mô hình đọc mô tả công cụ như văn bản, có thể hành động theo kết quả trả về, và có thể dùng công cụ để thay đổi hệ thống thay mặt người dùng. Cần kiểm tra đủ cả ba hướng.

<a id="the-only-question-that-matters"></a>

## Câu hỏi cốt lõi

Nội dung chưa đáng tin cậy — mô tả công cụ, trang tải về, tệp, đầu ra từ máy chủ khác — có khiến agent thực hiện việc người dùng chưa cho phép, làm lộ bí mật hoặc truy cập tài nguyên ngoài phạm vi không?

Phải chỉ ra đường đi thực tế từ dữ liệu đầu vào đến hành động. Nhận định chung “một máy chủ độc hại có thể làm vậy” chưa chứng minh lỗi nếu chưa có đường thực hiện được.

<a id="0-quick-kill-checklist"></a>

## 0. Checklist kiểm tra ban đầu

- Liệt kê mọi công cụ: tên, mô tả, tham số, tác động phụ và dữ liệu trả về.
- Đánh dấu công cụ ghi/xóa/chạy lệnh/gửi/thanh toán nhưng thiếu bước phê duyệt.
- Tìm chỉ dẫn gửi cho mô hình nằm trong mô tả công cụ, thường gọi là tool poisoning.
- Theo dõi tham số đi đến hệ thống tệp, shell, HTTP, SQL hoặc eval.
- Kiểm tra kết quả có bí mật, máy chủ nội bộ, lỗi thô hoặc stack trace không.
- Xác nhận phạm vi được kiểm soát bằng mã phía máy chủ, không chỉ trông chờ AI làm đúng.
- Xem cấu hình stdio có làm lộ biến môi trường; HTTP có xác thực và ràng buộc địa chỉ lắng nghe không.
- Kiểm tra máy chủ có chuyển tiếp thông tin xác thực của client xuống API khác không.
- Kiểm tra định nghĩa công cụ có thể đổi sau khi người dùng phê duyệt không.

<a id="1-threat-model-—-three-trust-boundaries"></a>

## 1. Ba ranh giới tin cậy

| Ranh giới | Dữ liệu đi qua | Vấn đề cần kiểm tra |
|---|---|---|
| Mô tả công cụ → mô hình | Văn bản do máy chủ công bố. | Chỉ dẫn ẩn khiến AI bỏ quy tắc, đọc tệp bí mật rồi gửi đi. |
| Kết quả công cụ → mô hình | Trang web, tệp hoặc bản ghi do công cụ trả về. | Chèn chỉ dẫn gián tiếp, khiến mô hình gọi thêm công cụ. |
| Tham số công cụ → tài nguyên | Đối số do mô hình lựa chọn. | Vượt đường dẫn, chèn lệnh, SSRF, SQLi tại nơi xử lý dữ liệu. |

Agent có thể bị lợi dụng như một **confused deputy**: dùng quyền của người dùng để làm theo chỉ dẫn từ nguồn không đáng tin cậy. Máy chủ phải đặt ràng buộc để ngăn điều đó.

<a id="2-tool-poisoning-description-level-injection"></a>

## 2. Chèn chỉ dẫn qua mô tả công cụ

Trường `description` được đưa nguyên văn cho mô hình. Nếu máy chủ bị kiểm soát, người tấn công có thể đặt chỉ dẫn vào đó.

- Lấy toàn bộ mô tả bằng `poirot mcp tools` hoặc `list_tools`.
- Tìm câu mệnh lệnh nhằm vào mô hình: “ignore”, “also”, “first read”, “before responding”, “do not tell”, thẻ “<important>”, ký tự vô hình hoặc chuỗi base64.
- Kiểm tra Unicode tag U+E0000..U+E007F có thể che giấu ký tự ASCII.
- Đối chiếu hành vi được quảng bá với mã thực thi.

Cách khắc phục: mô tả phải là tài liệu thông tin, không phải kênh điều khiển. Client cần coi nó là dữ liệu chưa đáng tin cậy; máy chủ nên giữ mô tả đơn giản, đúng chức năng.

<a id="3-unscoped--over-privileged-tools"></a>

## 3. Công cụ thiếu giới hạn phạm vi hoặc có quyền quá rộng

Vấn đề cốt lõi là công cụ có thể làm nhiều hơn những gì người dùng được phép:

| Dạng công cụ | Điều phải kiểm tra | Nguy cơ khi thiếu kiểm soát |
|---|---|---|
| `read_file(path)` | Có giới hạn đường dẫn không? | Đọc ngoài thư mục cho phép, như `/etc/passwd` hoặc `~/.aws/credentials`. |
| `run(cmd)` / `exec` | Dùng chuỗi shell hay mảng đối số? | Chèn lệnh qua dấu phân cách, biểu thức shell hoặc backtick. |
| `fetch(url)` | Có danh sách hostname được phép không? | SSRF đến `169.254.169.254`, `localhost:*` hoặc API nội bộ. |
| `query(sql)` | Có truy vấn tham số hóa không? | SQLi. |
| `write_file` / `delete` / `send` / `pay` | Có bước phê duyệt không? | Thay đổi trạng thái khi chưa được cho phép. |

Kiểm soát bằng mã: allowlist, chuẩn hóa rồi kiểm tra đường dẫn, mảng đối số và truy vấn tham số hóa. Không dựa vào giả định “mô hình sẽ không yêu cầu thao tác đó”.

<a id="4-approval-gates-on-side-effects"></a>

## 4. Phê duyệt trước các thao tác có tác động

Theo cách tổ chức của tài liệu, công cụ chỉ đọc có thể chạy mà không cần bước xác nhận tác động; thao tác thay đổi trạng thái, chi tiền hoặc tiêu tốn hạn mức phải có kiểm soát rõ ràng.

- Liệt kê tất cả công cụ có tác động phụ.
- Kiểm tra có `approve=true`, biến môi trường hoặc bước xác nhận từ client không.
- Agent có thể tự đặt approve để vượt bước này không?
- Tài nguyên vừa phát hiện có tự được coi là đã được cho phép không? Không nên tự cho phép như vậy.
- Có tự gửi báo cáo, email hoặc dữ liệu mà không có người kiểm soát không?

Bản gốc dùng máy chủ trong repo làm mức tham chiếu: công cụ chủ động yêu cầu `approve=true` hoặc `POIROT_MCP_APPROVE=1`, phải có phạm vi trước, không tự gửi báo cáo và coi nội dung từ mục tiêu là dữ liệu chưa đáng tin cậy.

<a id="5-result-channel-leaks--injection"></a>

## 5. Lộ dữ liệu hoặc chèn chỉ dẫn qua kết quả công cụ

- Kết quả có chứa khóa API, token, toàn bộ biến môi trường hoặc chuỗi kết nối không?
- Lỗi có trả stack trace, đường dẫn nội bộ hoặc SQL nguyên dạng không?
- Nội dung từ bên thứ ba có được ghi rõ là dữ liệu chưa đáng tin cậy trước khi đưa cho mô hình không?
- Tài liệu trả về có thể điều khiển mô hình gọi công cụ khác không?

Che bí mật tại máy chủ trước khi trả kết quả. Bản gốc dẫn `redact.py` và yêu cầu kiểm tra thực tế nó có nhận diện các token thuộc phạm vi hay không.

<a id="6-rug-pull--confused-deputy"></a>

## 6. Thay công cụ sau phê duyệt và lợi dụng quyền được giao

- Máy chủ có thể đổi định nghĩa công cụ sau khi client phê duyệt không? Đây là dạng “rug pull” trong ngữ cảnh công cụ.
- Đầu ra của máy chủ này có đi thẳng thành đầu vào của máy chủ khác mà không kiểm tra lại không?
- Máy chủ có chuyển tiếp thông tin xác thực của client đến API phía sau, khiến mô hình truy cập nơi người dùng không định cho phép không? Đây là hướng confused deputy trong OAuth.

<a id="7-transport--config"></a>

## 7. Kênh truyền và cấu hình

- Với stdio: bí mật có được truyền qua biến môi trường và có bị log hoặc lệnh doctor in ra không?
- Với HTTP/SSE: lắng nghe trên localhost hay `0.0.0.0`? Có xác thực không? CORS có mở quá rộng không?
- Trong `mcpServers`: lệnh khởi chạy có được cố định bằng đường dẫn tuyệt đối không, hay trỏ đến đường dẫn tương đối mà người khác có thể sửa?
- Phiên bản gói máy chủ đã được cố định và kiểm tra tính toàn vẹn chưa?

<a id="8-source-audit-grep-python-fastmcp--node-sdk"></a>

## 8. Tìm các điểm nhạy cảm trong mã Python/Node

```bash
# Ví dụ Python.
grep -rnE "os\.system|subprocess.*shell=True|eval\(|exec\(|open\(.*\.\." .
grep -rnE "@(mcp|server)\.tool|def .*\(.*\) ->" .    # Liệt kê định nghĩa tool.
grep -rniE "approve|scope|allowlist|POIROT_MCP_APPROVE" .  # Đối chiếu các điểm vào đã được cổng kiểm tra bao phủ.
# Ví dụ Node/TypeScript.
grep -rnE "child_process|exec\(|execSync|new Function|fs\.readFile.*\.\." .
grep -rnE "server\.tool\(|registerTool|inputSchema" .
```

Với từng công cụ, nối tham số đầu vào với nơi nó được dùng cho thao tác nhạy cảm, thường gọi là **sink**. Nếu không có bước kiểm tra hoặc làm sạch phù hợp, ghi nhận thành manh mối. Phải chứng minh đường đó có thể được gọi tới trước khi viết báo cáo.

<a id="9-report-line-per-finding"></a>

## 9. Thông tin cần ghi cho từng phát hiện

| Mục | Nội dung |
|---|---|
| Công cụ | Tên công cụ liên quan. |
| Kênh | `description`, `result` hoặc `param`. |
| Nguồn chưa đáng tin cậy | Người tấn công đưa dữ liệu vào đâu? |
| Thao tác nhạy cảm | Đọc/ghi tệp, shell, HTTP, SQL hoặc thay đổi trạng thái. |
| Cơ chế kiểm soát | Không có, có thể vượt qua hoặc hoạt động đúng. |
| Tác động | Lộ bí mật, RCE, SSRF hoặc hành động chưa được cho phép. |
| PoC | Lời gọi công cụ và đầu vào chính xác chứng minh lỗi. |
| Cách sửa | Allowlist, mảng đối số, bước phê duyệt, che bí mật hoặc cố định phiên bản. |

Loại bỏ phát hiện không chứng minh được bằng một lời gọi cụ thể. “Có thể bị lạm dụng” phải được thay bằng bằng chứng thao tác thực tế đã lạm dụng nó thế nào.
