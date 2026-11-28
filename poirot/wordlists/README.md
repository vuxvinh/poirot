# Các danh sách từ dùng để kiểm thử

Thư mục này chứa các danh sách đầu vào để công cụ lần lượt thử tên thư mục, endpoint và tham số HTTP. Cách thử nhiều giá trị theo danh sách thường được gọi là *fuzzing*. Ví dụ, công cụ ghép từng dòng trong `common.txt` vào một URL gốc để tìm đường dẫn có tồn tại trên máy chủ.

| Tệp | Nội dung và cách hiểu |
|:---|:---|
| `common.txt` | Tên thư mục và endpoint thường gặp, dùng để tìm tài nguyên web chưa được biết đến. |
| `api-endpoints.txt` | Các mẫu đường dẫn API REST, giúp khám phá nơi ứng dụng cung cấp dữ liệu hoặc chức năng qua API. |
| `params.txt` | Tên tham số HTTP thường gặp, dùng để kiểm tra ứng dụng có nhận những tham số chưa được thể hiện trên giao diện hay không. |
| `sensitive-files.txt` | Tên và mẫu đường dẫn của tệp sao lưu, cấu hình, `.env` và những tài nguyên có thể làm lộ dữ liệu nhạy cảm. |
| `raft-medium-dirs.txt` | Danh sách tên thư mục RAFT cỡ trung bình, phục vụ dò tìm đường dẫn web. |
| `REFERENCES.md` | Giải thích và dẫn tới các bộ danh sách lớn hơn như SecLists, OneListForAll, fuzz4bounty và PayloadsAllTheThings. |

Các tệp `.txt` là **dữ liệu đầu vào của công cụ**. Mỗi tên đường dẫn, tên tham số hoặc mẫu thử phải giữ nguyên để phép kiểm tra vẫn có cùng ý nghĩa. Phần hướng dẫn được dịch sang tiếng Việt, còn dữ liệu trong danh sách được giữ nguyên.

Khi cần danh sách rộng hơn, xem [SecLists](https://github.com/danielmiessler/SecLists) và hướng dẫn chọn nguồn trong [REFERENCES.md](REFERENCES.md).
