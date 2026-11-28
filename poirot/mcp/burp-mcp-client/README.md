# Kết nối Burp Suite qua MCP

Tích hợp này kết nối trợ lý bug bounty với Burp Suite thông qua [tiện ích MCP Server của PortSwigger](https://github.com/PortSwigger/mcp-server). Nhờ đó, trợ lý có thể làm việc với lưu lượng HTTP mà bạn đã thu thập trong Burp.

## Luồng kết nối hoạt động ra sao?

Burp Suite chạy tiện ích MCP Server và cung cấp đầu kết nối **SSE** tại `http://127.0.0.1:9876`. Trong cách kết nối được mô tả ở tài liệu gốc, ứng dụng MCP giao tiếp qua **stdio**, tức đầu vào và đầu ra chuẩn của một tiến trình. Một tệp JAR trung gian của Java đi kèm tiện ích sẽ chuyển tiếp dữ liệu giữa stdio và SSE.

```text
OpenCode/Claude ←stdio→ mcp-proxy-all.jar ←SSE→ Burp Suite :9876
```

Theo sơ đồ trên, trợ lý nói chuyện với tiến trình Java; tiến trình Java kết nối tới tiện ích đang chạy trong Burp trên cùng máy. Cách kết nối qua proxy SSE này không yêu cầu API key.

## Trợ lý có thể sử dụng những gì?

Sau khi kết nối Burp MCP, bộ công cụ có thể:

- **Đọc lịch sử proxy:** xem các yêu cầu và phản hồi mà Burp đã ghi nhận.
- **Lọc lưu lượng:** tìm theo máy chủ, phương thức HTTP, mã trạng thái hoặc kiểu nội dung.
- **Gửi hoặc phát lại yêu cầu:** đi qua Burp và sử dụng cookie xác thực phù hợp với yêu cầu đang kiểm tra.
- **Tạo payload Collaborator:** hỗ trợ kiểm tra qua kênh ngoài băng, thường dùng khi xác minh SSRF, XXE hoặc lỗi không trả kết quả trực tiếp.
- **Đọc phát hiện của Scanner:** lấy kết quả mà các lượt quét chủ động hoặc thụ động của Burp đã tạo ra.

## Các bước thiết lập

### Bước 1: Biên dịch và cài tiện ích MCP cho Burp

```bash
git clone https://github.com/PortSwigger/mcp-server.git
cd mcp-server
./gradlew embedProxyJar
# Tệp được tạo ra: build/libs/burp-mcp-all.jar
```

Trong Burp Suite, mở **Extensions → Add → Java**, rồi chọn tệp `burp-mcp-all.jar` vừa tạo.

### Bước 2: Trích xuất tệp JAR trung gian

Trong Burp Suite, mở thẻ **MCP → Extract proxy jar**. Lưu `mcp-proxy-all.jar` vào một vị trí cố định, ví dụ `~/.local/share/burp-mcp/mcp-proxy-all.jar`, để cấu hình ứng dụng luôn trỏ được tới tệp này.

### Bước 3: Kiểm tra máy chủ SSE của Burp

Địa chỉ mặc định trong hướng dẫn là `http://127.0.0.1:9876`. Mở thẻ **MCP** và xác nhận máy chủ đã được bật. Địa chỉ và cổng trong cấu hình ứng dụng phải khớp với thiết lập tại đây.

### Bước 4: Cấu hình ứng dụng MCP

Với **Claude Code**, thêm mục sau vào `~/.claude/settings.json`:

```json
{
  "mcpServers": {
    "burp": {
      "command": "java",
      "args": ["-jar", "/path/to/mcp-proxy-all.jar", "--sse-url", "http://127.0.0.1:9876"]
    }
  }
}
```

Thay đường dẫn mẫu `/path/to/mcp-proxy-all.jar` bằng vị trí tệp JAR đã lưu ở bước 2. Tên chương trình, tham số `--sse-url` và địa chỉ máy chủ phải phù hợp với bộ tiện ích bạn đang chạy.

Với **OpenCode**, ghép mục sau vào `opencode.json` ở gốc dự án hoặc `~/.config/opencode/config.json`:

```json
{
  "mcp": {
    "burp": {
      "type": "local",
      "enabled": true,
      "command": ["java", "-jar", "/path/to/mcp-proxy-all.jar", "--sse-url", "http://127.0.0.1:9876"]
    }
  }
}
```

Thư mục này cũng có `config.json` và `opencode-config.json` để tham khảo. Các tệp mẫu hiện mô tả những cách khởi động khác nhau: `config.json` dùng `burp-mcp-server.jar`, `BURP_API_URL=http://localhost:1337` và `BURP_API_KEY`; `opencode-config.json` dùng tệp JAR proxy cùng đầu kết nối SSE ở cổng 9876. Chọn cấu hình khớp với máy chủ và tệp JAR bạn cài, rồi điền đúng đường dẫn, địa chỉ và biến môi trường cần thiết.

### Bước 5: Kiểm tra kết nối

Khởi động Burp Suite, nạp tiện ích và bật máy chủ MCP. Sau đó, trong Claude Code hoặc OpenCode, dùng lệnh mẫu của tài liệu gốc:

```text
hunt target.com
```

Khi kết nối hoạt động, trợ lý có thể lấy dữ liệu từ lịch sử proxy để phục vụ bước kiểm tra mục tiêu.

## Cách làm khi chưa kết nối Burp

Các lệnh của bộ công cụ vẫn có thể sử dụng những phương án sau:

- Dùng `curl` để gửi HTTP; bạn cung cấp header xác thực cần thiết.
- Đưa yêu cầu và phản hồi đã thu thập vào bước xác minh theo cách thủ công.
- Dùng `webhook.site` hoặc Interactsh làm kênh nhận tương tác ngoài băng thay cho Collaborator.

## Xử lý sự cố

Giữ nguyên thông báo lỗi trong cột đầu để dễ đối chiếu với màn hình chương trình.

| Dấu hiệu hoặc thông báo | Cách kiểm tra |
|---|---|
| `Burp MCP not connected` — chưa kết nối được Burp MCP | Kiểm tra Burp đang chạy, tiện ích đã được nạp và máy chủ SSE đã bật. |
| `Connection refused on 9876` — kết nối tới cổng 9876 bị từ chối | Mở thẻ MCP trong Burp, kiểm tra địa chỉ/cổng rồi thử tắt và bật lại máy chủ. |
| `java not found` — không tìm thấy Java | Kiểm tra Java có trong biến PATH của môi trường khởi động ứng dụng; lệnh đối chiếu là `java --version`. |
| `No proxy history` — chưa có lịch sử proxy | Mở mục tiêu qua proxy Burp trước để tạo lưu lượng; máy chủ MCP chỉ đọc được dữ liệu Burp đã ghi nhận. |
| Cổng đang bị chương trình khác sử dụng | Đổi cổng trong thẻ MCP của Burp, sau đó cập nhật địa chỉ `--sse-url` tương ứng trong cấu hình ứng dụng. |
