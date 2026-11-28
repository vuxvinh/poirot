"""Luân chuyển JSONL theo dung lượng cho hunt memory.

Log chỉ nối thêm như audit.jsonl, patterns.jsonl và journal.jsonl có thể tăng lâu dài. Module đổi file cũ thành file.1, file.2... khi qua trần cấu hình, giữ N backup và loại bản cũ nhất. Rotation có cơ chế khóa độc quyền fcntl.LOCK_EX để phối hợp writer trên nền tảng hỗ trợ.
"""

import fcntl
import os
from pathlib import Path

DEFAULT_MAX_BYTES = 10 * 1024 * 1024  # Giới hạn mặc định 10 MB.
DEFAULT_KEEP = 3


def needs_rotation(path: Path, max_bytes: int) -> bool:
    """True nếu file tồn tại và lớn hơn max_bytes."""
    try:
        return path.stat().st_size >= max_bytes
    except FileNotFoundError:
        return False


def rotate(path: Path, keep: int = DEFAULT_KEEP) -> int:
    """Chuyển path thành path.1, đẩy các backup cũ thêm một số và bỏ bản ngoài keep. Không có path thì không làm gì. Trả số file xử lý theo cách đếm của hàm, gồm mục bị bỏ. Bên gọi cần giữ khóa độc quyền trên path hoặc file khóa tương ứng để tránh tranh chấp ghi."""
    if not path.exists():
        return 0

    # Bỏ backup cũ nhất path.{keep} nếu có.
    oldest = path.with_suffix(path.suffix + f".{keep}")
    if oldest.exists():
        try:
            oldest.unlink()
        except OSError as e:
            raise OSError(f"Failed to remove oldest backup {oldest}: {e}") from e

    # Đổi path.{i} thành path.{i+1}, đi từ keep-1 về 1.
    for i in range(keep - 1, 0, -1):
        src = path.with_suffix(path.suffix + f".{i}")
        dst = path.with_suffix(path.suffix + f".{i + 1}")
        if src.exists():
            try:
                os.replace(str(src), str(dst))
            except OSError as e:
                raise OSError(f"Failed to shift backup {src} → {dst}: {e}") from e

    # Đổi file đang dùng sang .1.
    first_backup = path.with_suffix(path.suffix + ".1")
    try:
        os.replace(str(path), str(first_backup))
    except OSError as e:
        raise OSError(f"Failed to rotate {path} → {first_backup}: {e}") from e
    return 1


def rotate_if_needed(
    path: Path,
    max_bytes: int = DEFAULT_MAX_BYTES,
    keep: int = DEFAULT_KEEP,
) -> bool:
    """Giữ khóa độc quyền rồi rotation nếu file vượt max_bytes; trả True khi đã làm. Các tiến trình gọi đồng thời phải kiểm lại dưới khóa, để bên tới sau không xoay lại dựa trên kích thước cũ."""
    if not needs_rotation(path, max_bytes):
        return False

    # Giữ khóa khi luân chuyển. O_RDONLY kết hợp O_CREAT
    # tách việc mở khóa khỏi descriptor nối dữ liệu của writer.
    # Quyền 0o600 vì memory có thể chứa dữ liệu recon mang secret.
    fd = os.open(str(path), os.O_RDONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        # Kiểm lại kích thước khi đang giữ khóa vì tiến trình khác có thể đã rotation.
        if not needs_rotation(path, max_bytes):
            return False
        rotate(path, keep=keep)
        return True
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def list_backups(path: Path, keep: int = DEFAULT_KEEP) -> list[Path]:
    """Trả đường backup tồn tại theo thứ tự .1 đến .keep."""
    out = []
    for i in range(1, keep + 1):
        bp = path.with_suffix(path.suffix + f".{i}")
        if bp.exists():
            out.append(bp)
    return out


def total_bytes(path: Path, keep: int = DEFAULT_KEEP) -> int:
    """Tổng byte của file đang dùng cùng mọi backup."""
    total = 0
    if path.exists():
        total += path.stat().st_size
    for bp in list_backups(path, keep=keep):
        total += bp.stat().st_size
    return total


def purge_backups(path: Path, keep: int = DEFAULT_KEEP) -> int:
    """Xóa mọi backup của path, trả số file đã loại."""
    removed = 0
    for bp in list_backups(path, keep=keep):
        bp.unlink()
        removed += 1
    return removed
