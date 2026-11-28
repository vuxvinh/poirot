"""Kho credential: đọc thông tin xác thực từ file .env được loại khỏi Git.

Thiết kế không ghi credential vào hunt-memory, lịch sử hội thoại hoặc bản lưu khác; giá trị được đọc để dùng trong tiến trình. Việc file .env đã nằm trong .gitignore cần được cấu hình thực tế.

Ví dụ:
    store = CredentialStore(Path('.env'))
    cookie = store.get('TARGET_COOKIE')
    headers = store.as_headers('TARGET_TOKEN', header_type='bearer')
"""

from pathlib import Path


class CredentialStore:
    """Đọc và quản lý credential từ .env mà không đưa giá trị vào phần hiển thị/log."""

    def __init__(self, env_path: str | Path):
        self._data: dict[str, str] = {}
        self._path = Path(env_path)
        if self._path.exists():
            self._load()

    def _load(self) -> None:
        """Đọc file .env thành các cặp khóa–giá trị."""
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip()
                # Bỏ cặp dấu nháy bao ngoài.
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                    value = value[1:-1]
                self._data[key] = value

    def get(self, key: str, default: str | None = None) -> str | None:
        """Lấy giá trị credential theo tên khóa."""
        return self._data.get(key, default)

    def has(self, key: str) -> bool:
        """Kiểm tra khóa tồn tại mà không hiển thị giá trị."""
        return key in self._data

    def keys(self) -> list[str]:
        """Trả các tên khóa credential, không trả giá trị."""
        return list(self._data.keys())

    def get_masked(self, key: str) -> str | None:
        """Trả bản che: ba ký tự đầu, sau đó là ***."""
        value = self._data.get(key)
        if value is None:
            return None
        if len(value) <= 3:
            return "***"
        return value[:3] + "***"

    def as_headers(self, key: str, header_type: str = "bearer") -> dict[str, str]:
        """Tạo dict header HTTP từ credential đã lưu.
        
        key: tên khóa cần dùng.
        header_type: bearer, cookie hoặc api_key.
        Trả header phù hợp; nếu không thấy khóa thì trả dict rỗng.
        """
        value = self._data.get(key)
        if value is None:
            return {}

        if header_type == "bearer":
            return {"Authorization": f"Bearer {value}"}
        elif header_type == "cookie":
            return {"Cookie": value}
        elif header_type == "api_key":
            return {"X-API-Key": value}
        return {}

    def __repr__(self) -> str:
        keys_str = ", ".join(self._data.keys())
        return f"CredentialStore(keys=[{keys_str}])"

    def __str__(self) -> str:
        masked = {k: self.get_masked(k) for k in self._data}
        pairs = ", ".join(f"{k}={v}" for k, v in masked.items())
        return f"CredentialStore({pairs})"
