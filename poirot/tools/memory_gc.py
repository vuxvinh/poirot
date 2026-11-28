#!/usr/bin/env python3
"""Memory GC: xem dung lượng và luân chuyển log JSONL của hunt-memory.

Tìm audit.jsonl, patterns.jsonl và journal.jsonl, báo kích thước từng file cùng backup. Có thể luân chuyển file vượt trần hoặc xóa backup theo tùy chọn.

Cách dùng:
  python -m tools.memory_gc : chỉ xem báo cáo.
  python -m tools.memory_gc --dir hunt-memory : chọn thư mục.
  python -m tools.memory_gc --rotate : yêu cầu luân chuyển theo điều kiện hiện có.
  python -m tools.memory_gc --rotate --max-mb 5 : trần 5 MB.
  python -m tools.memory_gc --purge-backups : xóa các backup .1/.2/.3 đang có.
"""

import argparse
import os
import sys
from pathlib import Path

# Cho phép import memory/ khi chạy script từ gốc repo.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools.banner import print_banner  # noqa: E402
from memory.rotation import (  # noqa: E402
    DEFAULT_KEEP,
    DEFAULT_MAX_BYTES,
    list_backups,
    purge_backups,
    rotate_if_needed,
    total_bytes,
)

# Chỉ các tên file này được luân chuyển; file khác trong thư mục giữ nguyên.
ROTATABLE = ("audit.jsonl", "patterns.jsonl", "journal.jsonl")


def _cases_report(root: Path) -> None:
    """Báo dung lượng fixture research_case cục bộ, không luân chuyển nhóm này."""
    cases = root / "cases"
    if not cases.is_dir():
        return
    files = sorted(cases.glob("*.json"))
    if not files:
        print(f"\nCases: {cases} (empty)")
        return
    total = sum(f.stat().st_size for f in files)
    print(f"\nCases: {cases}  files={len(files)}  bytes={total}")
    for f in files[:10]:
        print(f"  {f.name}")
    if len(files) > 10:
        print(f"  … +{len(files) - 10} more")


def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def _find_targets(root: Path) -> list[Path]:
    """Trả đường dẫn file JSONL đang dùng có thể rotation ở mọi cấp dưới root. Cũng nhận trường hợp file gốc đã mất nhưng còn backup để --purge-backups vẫn tìm và dọn được."""
    if not root.exists():
        return []
    found: set[Path] = set()
    for name in ROTATABLE:
        found.update(root.rglob(name))
        # Tìm backup không còn file gốc như audit.jsonl.1/.2/... và
        # đưa đường file gốc tương ứng vào danh sách để xử lý.
        for bp in root.rglob(name + ".*"):
            stem = bp.with_suffix("")  # Bỏ hậu tố .N.
            if stem.name == name:
                found.add(stem)
    return sorted(found)


def report(root: Path, max_bytes: int, keep: int) -> int:
    """In dung lượng từng file; trả số file vượt trần."""
    targets = _find_targets(root)
    if not targets:
        print(f"No rotatable files under {root}")
        _cases_report(root)
        return 0

    print(f"Scanning {root} (cap: {_human_size(max_bytes)}, keep: {keep})")
    print()
    print(f"{'FILE':<60} {'LIVE':>10} {'TOTAL':>10} {'BACKUPS':>8}  STATUS")
    print("-" * 100)

    over = 0
    for path in targets:
        live = path.stat().st_size if path.exists() else 0
        total = total_bytes(path, keep=keep)
        backups = len(list_backups(path, keep=keep))
        status = "OVER CAP" if live >= max_bytes else "ok"
        if live >= max_bytes:
            over += 1
        rel = path.relative_to(root) if path.is_relative_to(root) else path
        print(
            f"{str(rel):<60} {_human_size(live):>10} "
            f"{_human_size(total):>10} {backups:>8}  {status}"
        )
    _cases_report(root)
    return over


def do_rotate(root: Path, max_bytes: int, keep: int) -> int:
    """Luân chuyển các file vượt trần và trả số lượng đã xử lý."""
    rotated = 0
    for path in _find_targets(root):
        if rotate_if_needed(path, max_bytes=max_bytes, keep=keep):
            rotated += 1
            print(f"rotated: {path}")
    return rotated


def do_purge(root: Path, keep: int) -> int:
    """Xóa các backup hiện có và trả số file đã xóa."""
    removed = 0
    for path in _find_targets(root):
        n = purge_backups(path, keep=keep)
        if n:
            removed += n
            print(f"purged {n} backup(s): {path}")
    return removed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument(
        "--dir", default="hunt-memory",
        help="Hunt memory directory to scan (default: hunt-memory)",
    )
    parser.add_argument(
        "--max-mb", type=float, default=DEFAULT_MAX_BYTES / (1024 * 1024),
        help="Rotate files above this size in megabytes (default: 10)",
    )
    parser.add_argument(
        "--keep", type=int, default=DEFAULT_KEEP,
        help=f"Backups to retain (default: {DEFAULT_KEEP})",
    )
    parser.add_argument("--rotate", action="store_true", help="Rotate oversize files")
    parser.add_argument("--purge-backups", action="store_true", help="Delete all backups")
    args = parser.parse_args(argv)

    root = Path(args.dir).resolve()
    max_bytes = int(args.max_mb * 1024 * 1024)

    print_banner(
        "Memory GC · Hunt-memory JSONL rotation",
        target=str(root),
        steps=[
            ("Inspect", f"scan {root.name}/ for files over the cap"),
            ("Rotate",  f"keep {args.keep} backups, cap {args.max_mb:.0f} MB"),
            ("Purge",   "drop old backups when --purge-backups is set"),
        ],
    )

    over = report(root, max_bytes, args.keep)
    print()

    if args.purge_backups:
        removed = do_purge(root, args.keep)
        print(f"\nPurged {removed} backup file(s).")

    if args.rotate:
        rotated = do_rotate(root, max_bytes, args.keep)
        print(f"\nRotated {rotated} file(s).")
    elif over and not args.purge_backups:
        print(f"{over} file(s) over cap. Re-run with --rotate to rotate them.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
