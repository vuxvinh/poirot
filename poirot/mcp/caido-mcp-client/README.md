# Kết nối Caido qua MCP

Tích hợp này kết nối trợ lý bug bounty với [Caido](https://caido.io) qua máy chủ cộng đồng [`caido-mcp-server`](https://github.com/c0tton-fluff/caido-mcp-server). Caido là bộ công cụ kiểm tra bảo mật web viết bằng Rust, có chức năng proxy và xử lý lưu lượng HTTP.

Nếu bạn đang dùng Caido để thu thập lưu lượng mục tiêu, kết nối MCP giúp trợ lý truy cập những yêu cầu và phản hồi đã có trong Caido để tiếp tục phân tích.

## Trợ lý có thể sử dụng những gì?

Sau khi kết nối Caido MCP, bộ công cụ có thể:

- **Đọc lịch sử proxy:** xem các yêu cầu và phản hồi mà Caido đã ghi nhận.
- **Gửi yêu cầu bằng Replay:** nhận lại mã trạng thái, header và nội dung phản hồi ngay trong kết quả công cụ.
- **Gửi nhiều yêu cầu song song:** tài liệu gốc mô tả giới hạn tối đa 50 yêu cầu mỗi lô, phục vụ kiểm tra quyền truy cập, tham số hoặc endpoint.
- **Đọc phiên fuzzing:** truy cập các phiên thử nhiều đầu vào, kết quả và payload tương ứng.
- **Tìm và lọc lưu lượng:** theo máy chủ, phương thức HTTP, mã trạng thái hoặc kiểu nội dung.
- **Đọc trạng thái dự án:** gồm dự án, phạm vi kiểm thử và bản đồ tài nguyên đã phát hiện.

Máy chủ trong hướng dẫn được mô tả có cơ chế tự che các header `Authorization`, `Cookie`, `Set-Cookie` và API key trước khi trả kết quả cho mô hình. Mục đích là hạn chế đưa thông tin xác thực vào ngữ cảnh của LLM. Cần đối chiếu cơ chế này với đúng bản triển khai bạn chọn sử dụng.

## Các bước thiết lập

### Bước 1: Cài máy chủ Caido MCP

```bash
curl -fsSL https://raw.githubusercontent.com/c0tton-fluff/caido-mcp-server/main/install.sh | bash
```

Bạn cũng có thể biên dịch từ mã nguồn theo [README của dự án](https://github.com/c0tton-fluff/caido-mcp-server).

### Bước 2: Tạo token truy cập cá nhân trong Caido

1. Mở Caido, bằng ứng dụng desktop hoặc bản chạy qua CLI.
2. Vào **Settings → Developer → Personal Access Tokens**.
3. Tạo token mới và sao chép giá trị của nó để cấu hình kết nối.

### Bước 3: Đặt biến môi trường

```bash
export CAIDO_URL="http://127.0.0.1:8080"
export CAIDO_PAT="your-personal-access-token"
```

`CAIDO_URL` là địa chỉ Caido đang chạy. Thay `your-personal-access-token` bằng token vừa tạo. Muốn các biến được nạp trong những lần mở shell sau, thêm cấu hình phù hợp vào `~/.zshrc` hoặc `~/.bashrc`.

Nếu dùng OAuth, chạy `CAIDO_URL=http://localhost:8080 caido-mcp-server login` một lần để đăng nhập. Theo hướng dẫn của bản triển khai này, token được lưu tại `~/.caido-mcp/token.json`; khi dùng cơ chế đó có thể bỏ biến `CAIDO_PAT`.

### Bước 4: Thêm vào thiết lập Claude Code

Hướng dẫn gốc yêu cầu lấy mục `caido` trong `config.json` rồi ghép vào phần `mcpServers` của `~/.claude/settings.json`. Bản repo đang đối chiếu chưa kèm `config.json` cho Caido, nên cần chuẩn bị cấu hình Claude Code phù hợp với bản máy chủ đã chọn trước khi làm bước này. Lệnh sao chép trong tài liệu gốc là:

```bash
cp config.json ~/.claude/settings.json
```

Lệnh `cp` ở trên thay nội dung tệp đích bằng tệp mẫu. Khi tệp thiết lập đã có những cấu hình khác, ghép riêng mục `caido` để giữ lại chúng.

Tệp `opencode-config.json` đi kèm dùng cách khởi động `npx -y @caido/mcp-server` và các biến `CAIDO_API_KEY`, `CAIDO_URL`. Đây là cấu hình cho bản triển khai khác với quy trình dùng lệnh `caido-mcp-server` và `CAIDO_PAT` ở trên. Chọn cùng một bản triển khai cho bước cài đặt, tên lệnh và tên biến môi trường; các giá trị trong tệp JSON được giữ nguyên theo bản gốc.

### Bước 5: Kiểm tra kết nối

Khởi động Caido rồi dùng lệnh mẫu sau trong Claude Code:

```text
/hunt target.com
```

Khi kết nối thành công, trợ lý có thể đọc lịch sử proxy và tham chiếu các yêu cầu, phản hồi bạn đã thu thập.

## Dùng Burp và Caido trong cùng môi trường

Bạn có thể chạy cả hai máy chủ MCP cùng lúc. Theo quy trình được mô tả, trợ lý sử dụng nguồn có lưu lượng của mục tiêu hiện tại. Nếu chỉ dùng một công cụ, cấu hình mục tương ứng trong `mcpServers` để danh sách công cụ trợ lý nhìn thấy gọn hơn.

## Cách làm khi chưa kết nối Caido

Các lệnh của bộ công cụ vẫn có thể sử dụng những phương án sau:

- Dùng `curl` để gửi yêu cầu HTTP; bạn tự cung cấp header xác thực.
- Đưa yêu cầu và phản hồi vào bước xác minh theo cách thủ công.
- Dùng `webhook.site` hoặc Interactsh để nhận tương tác ngoài băng.

## Xử lý sự cố

Giữ nguyên thông báo lỗi trong cột đầu để dễ đối chiếu với kết quả thực tế.

| Dấu hiệu hoặc thông báo | Cách kiểm tra |
|---|---|
| `Caido MCP not connected` — chưa kết nối được Caido MCP | Kiểm tra Caido đang chạy và địa chỉ `CAIDO_URL` truy cập được; lệnh đối chiếu trong hướng dẫn là `curl $CAIDO_URL/health`. |
| `Unauthorized` — yêu cầu chưa được xác thực hoặc không được chấp nhận | Kiểm tra `CAIDO_PAT` đã được đặt và token còn hiệu lực; nếu dùng OAuth thì chạy lại `caido-mcp-server login`. |
| `No proxy history` — chưa có lịch sử proxy | Mở mục tiêu qua Caido trước để tạo lưu lượng; lịch sử proxy chứa dữ liệu bạn đã thu thập. |
| `Too many requests` — gửi quá nhiều yêu cầu | Bản máy chủ trong hướng dẫn giới hạn lô song song ở 50 yêu cầu; giảm số lượng yêu cầu mỗi lô trong hướng dẫn gửi cho trợ lý. |
