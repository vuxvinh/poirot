<a id="auth-aware-hunting"></a>

# Kiểm thử bằng phiên đăng nhập

Nhiều lỗi có tác động, như IDOR/BOLA, nâng quyền, vượt xác thực, mass assignment hoặc SSRF sau đăng nhập, chỉ xuất hiện khi hệ thống biết người gửi yêu cầu là ai. Pipeline mặc định chạy ẩn danh nên có thể không nhìn thấy chúng.

Tài liệu này hướng dẫn cung cấp thông tin phiên một lần để các công cụ phía sau tự gửi header xác thực. Những công cụ đó gồm `httpx`, `katana`, `ffuf`, `nuclei`, `dalfox` và các phép thử SQLi, SSTI, tải tệp.

<a id="quick-start"></a>

## Ba cách bắt đầu

Có thể truyền cờ trực tiếp cho một lần chạy, đặt biến môi trường cho những lệnh trong cùng shell hoặc lưu cấu hình vào tệp riêng cho từng mục tiêu:

```bash
# Cách A: cờ CLI cho một lượt chạy.
python3 poirot/tools/hunt.py --target target.com \
    --cookie "session=eyJabc..." \
    --bearer "eyJhbGciOiJIUzI1NiI..."

# Cách B: biến môi trường giữ qua các lệnh trong cùng shell.
export POIROT_COOKIE="session=eyJabc..."
export POIROT_BEARER="eyJhbGciOiJIUzI1NiI..."
python3 poirot/tools/hunt.py --target target.com

# Cách C: file cấu hình, tiện khi kiểm tra nhiều target.
cat > .private/target.json <<'JSON'
{
  "cookie": "session=eyJabc...",
  "headers": ["X-Org-Id: 42", "X-CSRF-Token: abc"]
}
JSON
python3 poirot/tools/hunt.py --target target.com --auth-file .private/target.json
```

Nên dùng thư mục `.private/` để lưu tệp thông tin phiên. Thư mục này đã được Git bỏ qua.

<a id="what-gets-authd"></a>

## Công đoạn nào nhận thông tin xác thực?

| Công đoạn | Công cụ | Có gửi thông tin xác thực? |
|---|---|---|
| Tìm tên miền con | subfinder, amass, crt.sh, wayback | Không; đây là thu thập thụ động. |
| Kiểm tra máy chủ đang hoạt động | httpx | Có. |
| Duyệt trang để thu thập URL | katana | Có. |
| Thu thập URL từ nguồn lưu trữ | gau, wayback | Không; đây là thu thập thụ động. |
| Phân tích JavaScript | curl + regex | Có. |
| Kiểm tra lộ tệp cấu hình | curl | Có. |
| Tìm thư mục bằng thử nhiều đường dẫn | ffuf | Có. |
| Chạy mẫu kiểm tra nuclei | nuclei | Có. |
| Xác minh PoC SQLi | curl đo thời gian | Có. |
| PoC tải tệp | curl multipart | Có. |
| Quét XSS | dalfox | Có. |
| Phép thử SSTI | curl | Có. |
| Nhận diện CMS | curl | Có. |
| Kiểm tra bỏ qua bước MFA | curl | Cố ý không gửi. |
| Kiểm tra bỏ chữ ký SAML | curl | Cố ý không gửi. |

Hai phép thử MFA và SAML giữ trạng thái ẩn danh vì chúng kiểm tra khả năng vượt bước xác thực. Các thao tác còn lại sử dụng cùng thông tin phiên khi có hỗ trợ.

<a id="cli-flags"></a>

## Các cờ dòng lệnh

Các lần chạy `poirot/tools/hunt.py` nhận những cờ sau:

| Cờ | Ý nghĩa |
|---|---|
| `--auth-header 'Name: value'` | Thêm một header; có thể truyền nhiều lần. |
| `--cookie 'session=...'` | Cách viết ngắn để gửi header Cookie. |
| `--bearer 'eyJ...'` | Gửi Authorization theo dạng Bearer. |
| `--api-key 'k'` | Gửi khóa qua header X-API-Key. |
| `--auth-file PATH` | Đọc cấu hình từ JSON hoặc tệp kiểu .env. |
| `--auth-from-env` | Chọn đọc từ biến môi trường; cũng được tự nhận diện nếu đã đặt biến liên quan. |

`scripts/full_hunt.sh` vẫn dùng các cờ `--cookie` và `--token` có sẵn. Giá trị được chuyển tiếp đến httpx, katana, ffuf, nuclei và dalfox.

<a id="env-vars"></a>

## Các biến môi trường

| Biến | Giá trị |
|---|---|
| `POIROT_COOKIE` | Chuỗi cookie. |
| `POIROT_BEARER` | Token xác thực theo kiểu Bearer. |
| `POIROT_API_KEY` | Khóa API gửi qua X-API-Key. |
| `POIROT_AUTH_HEADER` | Danh sách header theo dạng “Name: value”, mỗi dòng một mục. |

Khi khởi chạy, `poirot/tools/hunt.py` hợp nhất các nguồn thành một phiên, loại bỏ header trùng và xuất hai biến cho tiến trình con:

- `POIROT_AUTH_HEADERS`: danh sách header đã hợp nhất, phân tách bằng xuống dòng.
- `POIROT_SESSION_ID`: 12 ký tự đầu của `sha256(headers)`, dùng làm dấu nhận diện ngắn và ổn định.

Các script Bash nạp `poirot/tools/_auth_helper.sh` để chuyển chúng thành mảng tham số:

```bash
. poirot/tools/_auth_helper.sh
curl -sk "${BB_AUTH_ARGS[@]}" "$url"
nuclei -l "$list" "${BB_AUTH_ARGS[@]}" -o "$out"
```

Không có thông tin phiên thì mảng rỗng, hành vi không đổi. Chạy ẩn danh vẫn là mặc định.

<a id="audit-trail"></a>

## Theo dõi yêu cầu theo phiên

Mỗi yêu cầu đi qua `poirot/memory/audit_log.py` được ghi kèm `session_id`, cùng mã hash 12 ký tự nói trên. Không ghi trực tiếp giá trị cookie hoặc token.

```bash
jq -r 'select(.session_id) | "\(.session_id) \(.method) \(.url)"' \
    hunt-memory/audit.jsonl | sort -u
```

Khi đổi thông tin xác thực, hash cũng đổi. Nhờ vậy, có thể đối chiếu phát hiện với phiên đã dùng mà không cần ghi bí mật vào nhật ký.

<a id="auth-file-format"></a>

## Định dạng tệp thông tin phiên

Ưu tiên JSON. Có thể khai báo cookie, bearer, khóa API, tên header cho khóa và danh sách header bổ sung:

```json
{
  "cookie": "session=eyJabc...",
  "bearer": "eyJhbGciOi...",
  "api_key": "ak_live_...",
  "api_key_header": "X-Token",
  "headers": [
    "X-Org-Id: 42",
    "X-Tenant: acme"
  ]
}
```

Cũng có thể dùng riêng một mảng các chuỗi header:

```json
["Cookie: session=abc", "X-Org-Id: 42"]
```

Hoặc dùng định dạng kiểu `.env`:

```
POIROT_COOKIE=session=eyJabc
POIROT_BEARER=eyJhbGciOi
X-API-Key=ak_live_xxx
```

<a id="multiple-sessions-low-priv-vs-high-priv"></a>

## Dùng hai phiên có quyền khác nhau

Khi kiểm tra IDOR hoặc nâng quyền, giữ hai tệp riêng: `.private/user-a.json` cho phiên quyền thấp và `.private/user-b.json` cho phiên quyền cao.

```bash
python3 poirot/tools/hunt.py --target target.com --auth-file .private/user-a.json
python3 poirot/tools/hunt.py --target target.com --auth-file .private/user-b.json
```

Các bản ghi nhật ký sẽ có `session_id` khác nhau, giúp so sánh một endpoint phản hồi thế nào đối với từng danh tính.

<a id="safety"></a>

## Cách bảo vệ thông tin phiên

- Không đưa giá trị xác thực vào `repr()`, `str()`, log hay bộ nhớ săn lỗi.
- Từ chối ký tự CR/LF trong giá trị header để tránh chính yêu cầu của công cụ bị chèn header.
- `session_id` là hash; lộ nhật ký không trực tiếp làm lộ thông tin xác thực từ trường này.
- `.private/` và `.env` đều được Git bỏ qua.
- Chỉ bật `--auth-from-env` trên máy đáng tin cậy; tiến trình khác chạy dưới cùng người dùng có thể đọc biến môi trường.

<a id="adding-auth-to-a-custom-script"></a>

## Thêm hỗ trợ phiên vào script riêng

Ví dụ sau tạo `AuthSession`, lấy danh sách header cho thư viện HTTP Python và truyền cấu hình sang tiến trình Bash con:

```python
from tools.auth_session import AuthSession

session = AuthSession.from_sources(
    file=".private/target.json",
    headers=["X-Custom: extra"],
)
print(session.describe())          # Ví dụ dòng trạng thái chỉ có mã phiên b181f318fb10 và tên header Authorization/Cookie/X-Custom, không phải giá trị secret.

# Với thư viện HTTP Python:
import requests
requests.get(url, headers=session.headers_dict())

# Với tiến trình con subprocess:
import subprocess, os
env = os.environ.copy()
session.export_to_env(env)
subprocess.run(["bash", "poirot/tools/recon_engine.sh", target], env=env)
```
