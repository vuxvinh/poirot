# poirot

**Trợ lý kiểm thử bảo mật bằng AI.**

Tên repo và lệnh terminal: `poirot`. Package Python: `poirot`.

poirot kết hợp hướng dẫn cho AI agent với mã Python và shell để thu thập thông tin mục tiêu, kiểm thử, xác minh bằng chứng và soạn bản nháp báo cáo. Bản này chạy bằng mã trong chính repo của bạn.

## Bắt đầu từ mã nguồn của bạn

Yêu cầu: Python 3.10 trở lên. Mở terminal tại thư mục có tệp `pyproject.toml`:

```powershell
python -m poirot --help
python -m poirot --version
```

Hai lệnh trên dùng thư viện chuẩn, không gọi AI hay chạy quét. Trên Windows, nếu máy sử dụng Python Launcher, có thể thay `python` bằng `py`.

Để cài thư viện cần thiết và tạo lệnh `poirot` trong môi trường riêng:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m poirot setup
.\.venv\Scripts\python.exe -m poirot chat
```

Trên Linux hoặc WSL:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/poirot setup
.venv/bin/poirot chat
```

`pip install -e .` cài **checkout hiện tại**, đồng thời cho phép sửa mã và dùng ngay thay đổi. Pip có thể tải các thư viện phụ thuộc. Chức năng AI cần provider đã cấu hình và API key hoặc máy chủ mô hình cục bộ tương ứng.

## Các lệnh chính

Sau khi cài và kích hoạt môi trường Python, có thể gọi:

| Lệnh | Công dụng |
|---|---|
| `poirot setup` | Chọn provider và model AI |
| `poirot chat` | Trao đổi với AI trong terminal |
| `poirot recon <mục-tiêu>` | Thu thập thông tin và phân tích bề mặt |
| `poirot hunt <mục-tiêu>` | Chạy recon, scanner và phân tích AI |
| `poirot validate "mô tả phát hiện"` | Sàng lọc phát hiện bằng AI |
| `poirot report --findings-dir <thư-mục>` | Soạn bản nháp từ dữ liệu đã có |
| `poirot status` | Xem trạng thái pipeline |

Có thể thay `poirot` bằng `python -m poirot` khi dùng đúng Python của môi trường đã cài phụ thuộc. Tên `poirot` là tên package/lệnh của dự án; chưa có công bố lên PyPI.

Recon và scanner dùng Bash cùng các công cụ ngoài như subfinder, httpx, nuclei, katana, ffuf. Dùng Linux/WSL cho toàn bộ pipeline và cài các công cụ cần thiết bằng trình quản lý package hoặc hướng dẫn chính thức của từng công cụ. Chỉ chạy kiểm thử trên mục tiêu nằm trong phạm vi được cấp phép.

## Cấu trúc thư mục

```text
poirot/
├── README.md             # Giới thiệu và cách chạy
├── pyproject.toml        # Tên package, dependencies, lệnh CLI
├── poirot/               # Package chính, CLI, agent và các công cụ
│   ├── engine.py         # Phân tích lệnh và điều phối CLI
│   ├── brain.py          # Kết nối và phân tích bằng AI
│   ├── agent.py          # Vòng lặp agent và gọi công cụ
│   ├── tools/            # Recon, scanner, scope, xác minh...
│   ├── agents/           # Mô tả các vai trò AI
│   ├── memory/           # Mã quản lý lịch sử và bằng chứng
│   ├── mcp/              # Tích hợp MCP
│   └── wordlists/        # Tài nguyên đầu vào kiểm thử
├── commands/             # Hướng dẫn lệnh slash cho agent
├── skills/               # Kiến thức và phương pháp cho agent
├── rules/                # Quy tắc kiểm thử và báo cáo
├── hooks/                # Cấu hình hook của môi trường agent
├── scripts/              # Script tiện ích
├── docs/                 # Hướng dẫn và tài liệu kỹ thuật
│   └── reference/        # Tài liệu tham khảo
├── tests/                # Kiểm thử
├── web3/                 # Tài liệu và tài nguyên Web3
├── LICENSES/             # Các tệp giấy phép
└── AGENTS.md             # Quy ước dành cho trợ lý làm việc trong repo
```

Mã thực thi nằm trong `poirot/`; `commands/` và `skills/` chứa hướng dẫn cho môi trường AI. Không tự động đăng ký các lệnh slash khi cài package Python.

## Thứ tự đọc để hiểu dự án

1. [Cài đặt và chạy](docs/SETUP.md).
2. [Bản đồ kiến trúc và luồng xử lý](docs/ARCHITECTURE.md).
3. [Quy ước agent](AGENTS.md) và [danh mục command](commands/README.md).
4. `poirot/engine.py` → `poirot/brain.py` → các công cụ được gọi.
5. [Khả năng và giới hạn](docs/CAPABILITY-GAPS.md), rồi đối chiếu mã và test thực tế.
