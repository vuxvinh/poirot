"""Bộ che secret tập trung theo quy tắc xác định.

Mọi đường lưu bền — evidence, trace, file phiên, memory JSONL, bundle export và bản xem lại — phải đưa dữ liệu qua redact_obj() trước khi ghi, không lưu thô rồi mới che.

Thiết kế cần giữ: cùng đầu vào cho cùng đầu ra, không dùng thời gian/ngẫu nhiên; che hai lần không đổi kết quả đã che; kiểm cả tên khóa nhạy cảm lẫn dạng nội dung như JWT, cloud key, bearer/basic, cookie, credential trong URL và query secret; giữ văn bản/ID/URL không nhạy cảm khi không khớp mẫu.

Giới hạn: chỉ nhận diện mẫu và khóa đã biết. Secret kiểu mới trong văn bản tự do không có tiền tố/từ khóa có thể không được che. Không xóa mọi chuỗi entropy cao vì sẽ làm hỏng hash, ID và payload hợp lệ mà caller cần. Xem docs/phase3-evidence-provenance.md.
"""

from __future__ import annotations

import re
from typing import Any

PLACEHOLDER = "[REDACTED]"

# Các tên khóa mà giá trị luôn phải che dù nội dung có dạng gì.
# So không phân biệt hoa/thường, chuẩn hóa dấu gạch nối/gạch dưới
# để x-api-key, x_api_key và API KEY được xử lý tương ứng.
SENSITIVE_KEYS = frozenset({
    "password", "passwd", "pwd",
    "secret", "clientsecret", "client_secret",
    "apikey", "api_key", "xapikey", "x_api_key",
    "token", "accesstoken", "access_token", "refreshtoken", "refresh_token",
    "idtoken", "id_token",
    "authorization", "auth", "bearer",
    "cookie", "cookies", "setcookie", "set_cookie",
    "session", "sessionid", "session_id", "sessiontoken", "session_token",
    "credential", "credentials",
    "privatekey", "private_key",
    "awssecretaccesskey", "aws_secret_access_key", "secretaccesskey",
    "clientkey", "signingkey", "signing_key",
    "email", "phone", "ssn",
})


def _norm_key(key: str) -> str:
    return re.sub(r"[\s\-]", "_", key).strip().lower()


# Khóa nhạy cảm nếu nằm trong SENSITIVE_KEYS hoặc có thành phần
# tên là từ chỉ secret. Nhờ vậy nhận X-Auth-Token/proxy-authorization
# mà không coi content_type bình thường là bí mật.
_SENSITIVE_COMPONENTS = frozenset({
    "password", "passwd", "pwd", "secret", "token", "apikey",
    "authorization", "cookie", "cookies", "credential", "credentials",
    "email", "phone", "ssn",
})


def _key_is_sensitive(key: str) -> bool:
    norm = _norm_key(key)
    if norm in SENSITIVE_KEYS:
        return True
    return any(part in _SENSITIVE_COMPONENTS for part in norm.split("_"))


# Mỗi mẫu nội dung là cặp regex đã compile và replacement;
# replacement có thể là chuỗi có backreference hoặc callable, xét mẫu cụ thể trước.
# Giá trị thay là token cố định không khớp lại chính mẫu đó hoặc mẫu khác,
# giúp chạy redaction lặp không tiếp tục làm đổi dữ liệu.
_PATTERNS: list[tuple[re.Pattern, Any]] = [
    # Khối PEM private key nhiều dòng.
    (re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        r"[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
     "[REDACTED:private_key]"),
    # JWT gồm ba đoạn Base64URL.
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"),
     "[REDACTED:jwt]"),
    # Mã access key AWS.
    (re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{12,}\b"),
     "[REDACTED:aws_key]"),
    # Khóa API của Google.
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "[REDACTED:google_key]"),
    # Token truy cập OAuth của Google.
    (re.compile(r"\bya29\.[0-9A-Za-z_\-]+"), "[REDACTED:token]"),
    # Token của Slack.
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}"), "[REDACTED:slack_token]"),
    # Token GitHub: classic, fine-grained và app.
    (re.compile(r"\bgh[opusr]_[A-Za-z0-9]{20,}"), "[REDACTED:github_token]"),
    (re.compile(r"\bgithub_pat_[0-9A-Za-z_]{22,}"), "[REDACTED:github_token]"),
    # Khóa kiểu sk- của OpenAI/Stripe theo pattern nguồn.
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}"), "[REDACTED:api_key]"),
    (re.compile(r"\b[rsp]k_live_[0-9A-Za-z]{10,}"), "[REDACTED:stripe_key]"),
    # Khóa SendGrid.
    (re.compile(r"\bSG\.[\w-]{16,}\.[\w-]{16,}"), "[REDACTED:sendgrid_key]"),
    # Authorization Basic với Base64, xét trước quy tắc header/bearer tổng quát.
    (re.compile(r"(?i)(authorization\s*:\s*basic)\s+[A-Za-z0-9+/=]+"),
     lambda m: f"{m.group(1)} {PLACEHOLDER}"),
    # Authorization Bearer hoặc bearer token viết tự do.
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+"), f"Bearer {PLACEHOLDER}"),
    # Che toàn bộ giá trị Cookie/Set-Cookie trên một dòng header.
    (re.compile(r"(?i)(set-cookie|cookie)\s*:\s*[^\r\n]+"),
     lambda m: f"{m.group(1)}: {PLACEHOLDER}"),
    # Credential trong authority URL dạng scheme://user:pass@host.
    (re.compile(r"://[^/@\s:]+:[^/@\s]+@"), "://[REDACTED]@"),
    # Tham số query chứa secret: giữ tên, che giá trị.
    (re.compile(
        r"(?i)([?&](?:access_?token|api_?key|apikey|token|key|sig|signature|"
        r"auth|password|passwd|pwd|session_?id|secret|x-amz-signature)=)"
        r"[^&#\s\"']+"),
     lambda m: f"{m.group(1)}{PLACEHOLDER}"),
    # Giá trị JSON/form có nháy như password hoặc token.
    # Quy tắc không nháy bên dưới không vượt dấu nháy nên phải xét dạng có nháy trước.
    (re.compile(
        r"""(?i)(["']?)(api[_-]?key|apikey|client_secret|secret|password|passwd|pwd|"""
        r"""access_token|refresh_token|authorization|token)\1(\s*[:=]\s*)"""
        r"""(["'])([^"']*)\4"""),
     lambda m: f"{m.group(1)}{m.group(2)}{m.group(1)}{m.group(3)}{m.group(4)}{PLACEHOLDER}{m.group(4)}"),
    # Khóa nhạy cảm kiểu key=value hoặc key: value trong văn bản tự do.
    (re.compile(
        r"(?i)\b(api[_-]?key|apikey|client_secret|secret|password|passwd|pwd|"
        r"access_token|refresh_token|authorization|token)\b(\s*[:=]\s*)"
        r"[^\s,;&\"']+"),
     lambda m: f"{m.group(1)}{m.group(2)}{PLACEHOLDER}"),
]


def redact_text(text: str) -> str:
    """Áp mọi pattern nội dung lên chuỗi; cùng đầu vào cho cùng đầu ra, chạy lại không đổi thêm."""
    if not text:
        return text
    out = text
    for pat, repl in _PATTERNS:
        out = pat.sub(repl, out)
    return out


def redact_obj(obj: Any) -> Any:
    """Che đệ quy cấu trúc kiểu JSON: dict có khóa nhạy cảm thì thay toàn giá trị; khóa khác tiếp tục duyệt. List/tuple duyệt từng mục; chuỗi áp pattern nội dung; scalar khác giữ nguyên."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and _key_is_sensitive(k):
                out[k] = PLACEHOLDER
            else:
                out[k] = redact_obj(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact_obj(x) for x in obj]
    return obj


def redact_kv(key: str, value: Any) -> Any:
    """Che một giá trị theo tên khóa trước, sau đó theo nội dung."""
    if isinstance(key, str) and _key_is_sensitive(key):
        return PLACEHOLDER
    return redact_obj(value)
