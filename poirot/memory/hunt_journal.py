"""Hunt journal: nối sự kiện nghiên cứu/finding vào journal.jsonl.

Khôi phục lớp ghi mỏng sau khi HuntJournal từng bị bỏ, để /remember và hook validate lưu được bản ghi đã kiểm schema, có luân chuyển file.
"""

from __future__ import annotations

import fcntl
import json
from pathlib import Path

from memory.rotation import DEFAULT_KEEP, DEFAULT_MAX_BYTES, rotate_if_needed
from memory.schemas import SchemaError, validate_journal_entry


class HuntJournal:
    """Nối bản ghi journal đã xác thực vào file JSONL."""

    def __init__(
        self,
        path: str | Path,
        max_bytes: int = DEFAULT_MAX_BYTES,
        keep_backups: int = DEFAULT_KEEP,
    ):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max_bytes
        self.keep_backups = keep_backups

    def append(self, entry: dict) -> dict:
        """Kiểm schema rồi nối một bản ghi; trả bản ghi hợp lệ."""
        validated = validate_journal_entry(entry)
        rotate_if_needed(self.path, max_bytes=self.max_bytes, keep=self.keep_backups)
        line = json.dumps(validated, ensure_ascii=False, separators=(",", ":"))
        with open(self.path, "a", encoding="utf-8") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                f.write(line + "\n")
                f.flush()
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        return validated

    def read_all(self) -> list[dict]:
        """Đọc lần lượt journal, bỏ dòng hỏng."""
        if not self.path.exists():
            return []
        rows: list[dict] = []
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return rows


def default_journal_path(memory_dir: str | Path | None = None) -> Path:
    """Tìm journal.jsonl trong thư mục hunt-memory."""
    root = Path(memory_dir) if memory_dir else Path("hunt-memory")
    return root / "journal.jsonl"


__all__ = ["HuntJournal", "default_journal_path", "SchemaError"]
