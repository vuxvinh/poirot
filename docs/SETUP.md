# Cài và chạy bản poirot của bạn

## Chọn đúng mã nguồn

Dùng thư mục `poirot` có `pyproject.toml`, hoặc clone từ repo poirot bạn đã đẩy mã lên. Chưa có URL repo riêng nên hướng dẫn không tự điền địa chỉ GitHub.

## Chạy trực tiếp

Python 3.10 trở lên; mở terminal ở gốc dự án:

```bash
python -m poirot --help
python -m poirot --version
```

Hai lệnh trên không cần thư viện bổ sung. Chức năng AI sử dụng `requests` và provider đã cấu hình; các tính năng tùy chọn có phụ thuộc riêng.

## Cài trong môi trường riêng

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m poirot setup
.\.venv\Scripts\python.exe -m poirot chat
```

Linux/WSL:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m poirot setup
.venv/bin/python -m poirot chat
```

Để dùng MCP, cài extra của chính checkout này:

```bash
python -m pip install -e '.[mcp]'
```

Với kiểm thử pytest, dùng `python -m pip install -e '.[test]'`. Một số bài kiểm thử có thể yêu cầu Bash, công cụ ngoài hoặc các bộ cài chưa có trong repo. Bộ kiểm tra điểm vào poirot dùng thư viện chuẩn:

```bash
python -m unittest discover -s tests -p test_poirot_entrypoint.py -v
```

## Các lớp phụ thuộc

| Lớp | Cần gì |
|---|---|
| Trợ giúp và xem phiên bản | Python |
| Chat, diễn giải, sàng lọc bằng AI | Dependencies Python, cấu hình provider/model, API key hoặc máy chủ mô hình cục bộ |
| Recon và scanner shell | Linux/WSL, Bash và binary cần cho từng bước |
| MCP | Extra `[mcp]` và công cụ mà adapter tương ứng gọi |
| Lệnh slash trong trợ lý | Tích hợp `commands/` và `skills/` theo môi trường agent; cài Python không tự làm việc này |

`setup` ghi cấu hình provider; không cài binary scanner. Xem [kiến trúc](ARCHITECTURE.md) để phân biệt các đường chạy.

## Cấu hình và dữ liệu

Các đường dẫn của package poirot:

- Cấu hình provider: `~/.poirot/config.json` (Windows: thư mục `.poirot` trong hồ sơ người dùng).
- Đường CLI qua `engine.py`: mặc định ghi `recon/`, `findings/`, `reports/` bên trong `poirot/` khi thư mục đó ghi được; có thể đặt `POIROT_HOME` để đổi gốc dữ liệu CLI.
- Công cụ gọi trực tiếp có cách chọn đường dẫn riêng. Ví dụ lead board mặc định dùng `poirot/memory/leads/`; không giả định mọi công cụ đều đọc `POIROT_HOME`.
- Dữ liệu sinh ra và môi trường `.venv` được loại khỏi Git bằng `.gitignore`.

## Đóng gói và cập nhật

Cài editable (`-e .`) dùng trực tiếp mã bạn sửa. Để tạo wheel từ bản của mình:

```bash
python -m pip wheel --no-deps --wheel-dir dist .
```

Wheel cung cấp CLI và tài nguyên trong package lõi `poirot`; khi cần chỉnh hoặc tích hợp các thư mục hướng dẫn ở gốc như `commands/` và `skills/`, dùng checkout đầy đủ. Việc build có thể tải build dependencies. Tên package `poirot` chưa được kiểm tra hoặc đăng ký trên PyPI.
