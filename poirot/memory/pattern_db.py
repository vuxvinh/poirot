"""Cơ sở dữ liệu kỹ thuật từng thành công, lập chỉ mục theo nhóm lỗi và tech stack.

Lưu JSONL mỗi dòng một mục; so khớp chấp nhận giao một phần công nghệ để học lại kinh nghiệm giữa các target. Kết quả khớp là gợi ý nghiên cứu, chưa chứng minh target mới có cùng lỗi.
"""

import fcntl
import json
import os
import sys
from pathlib import Path

from memory.rotation import DEFAULT_KEEP, DEFAULT_MAX_BYTES, rotate_if_needed
from memory.schemas import validate_pattern_entry, SchemaError


class PatternDB:
    """Đọc, ghi và tìm pattern từ các phiên kiểm thử."""

    def __init__(
        self,
        path: str | Path,
        max_bytes: int = DEFAULT_MAX_BYTES,
        keep_backups: int = DEFAULT_KEEP,
    ):
        """path: file patterns.jsonl, tạo thư mục cha nếu cần.
        max_bytes: trần để luân chuyển.
        keep_backups: số backup được giữ.
        """
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max_bytes
        self.keep_backups = keep_backups
        # Chỉ mục loại trùng theo target, vuln_class và technique, chỉ nạp
        # khi save() lần đầu để không đọc ngay lúc mở instance.
        # Loại trùng giữa tiến trình chỉ là best-effort:
        # hai instance độc lập có thể cùng thấy chưa có khóa
        # trước khi bên nào ghi, tạo thêm một dòng JSONL trùng.
        self._dedup_keys: set[tuple[str, str, str]] | None = None

    @staticmethod
    def _dedup_key(entry: dict) -> tuple[str, str, str]:
        return (entry.get("target", ""), entry.get("vuln_class", ""), entry.get("technique", ""))

    def _load_dedup_keys(self) -> set[tuple[str, str, str]]:
        """Tạo tập khóa loại trùng bằng một lượt đọc file. Bỏ dòng hỏng vì không tạo được bản ghi hợp lệ để đối chiếu; read_all đã có cảnh báo về chúng."""
        keys: set[tuple[str, str, str]] = set()
        if not self.path.exists():
            return keys
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                keys.add(self._dedup_key(entry))
        return keys

    def save(self, entry: dict) -> bool:
        """Kiểm schema và lưu pattern. Trả True nếu lưu mới, False nếu trùng target + vuln_class + technique."""
        validated = validate_pattern_entry(entry)

        if self._dedup_keys is None:
            self._dedup_keys = self._load_dedup_keys()

        key = self._dedup_key(validated)
        if key in self._dedup_keys:
            return False

        line = json.dumps(validated, separators=(",", ":")) + "\n"
        encoded = line.encode("utf-8")

        rotate_if_needed(self.path, max_bytes=self.max_bytes, keep=self.keep_backups)

        fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                written = os.write(fd, encoded)
                if written != len(encoded):
                    raise OSError(f"Partial write: {written}/{len(encoded)} bytes")
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

        self._dedup_keys.add(key)
        return True

    def read_all(self, *, validate: bool = True) -> list[dict]:
        """Đọc mọi pattern, bỏ dòng hỏng và cảnh báo."""
        if not self.path.exists():
            return []

        entries = []
        with open(self.path, "r", encoding="utf-8") as f:
            for lineno, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError as e:
                    print(
                        f"WARNING: {self.path} line {lineno} is corrupted "
                        f"(skipping): {e}",
                        file=sys.stderr,
                    )
                    continue

                if validate:
                    try:
                        validate_pattern_entry(entry)
                    except SchemaError as e:
                        print(
                            f"WARNING: {self.path} line {lineno} failed "
                            f"validation (skipping): {e}",
                            file=sys.stderr,
                        )
                        continue

                entries.append(entry)

        return entries

    def match(self, *, vuln_class: str | None = None,
              tech_stack: list[str] | None = None) -> list[dict]:
        """Tìm pattern theo vuln_class khớp đúng và/hoặc tech_stack có ít nhất một công nghệ giao nhau. Trả kết quả ưu tiên payout cao hơn rồi mới tới gần đây hơn."""
        patterns = self.read_all()

        if vuln_class is not None:
            patterns = [p for p in patterns if p.get("vuln_class") == vuln_class]

        if tech_stack is not None:
            query_set = {t.lower() for t in tech_stack}
            patterns = [
                p for p in patterns
                if query_set & {t.lower() for t in p.get("tech_stack", [])}
            ]

        # Sắp thưởng cao trước, sau đó bản mới hơn.
        patterns.sort(
            key=lambda p: (p.get("payout", 0), p.get("ts", "")),
            reverse=True,
        )

        return patterns
