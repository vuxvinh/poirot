"""Kiểm tra memory/rotation.py: luân chuyển theo giới hạn dung lượng, giữ backup và ghi đồng thời."""

import json
import multiprocessing as mp
import os
from pathlib import Path

import pytest

from memory.audit_log import AuditLog
from memory.pattern_db import PatternDB
from memory.rotation import (
    DEFAULT_KEEP,
    list_backups,
    needs_rotation,
    purge_backups,
    rotate,
    rotate_if_needed,
    total_bytes,
)
from memory.schemas import CURRENT_SCHEMA_VERSION, make_audit_entry


def _write_bytes(path: Path, n: int) -> None:
    """Ghi n byte vào path, gồm một dòng ký tự a và newline."""
    path.write_bytes(b"a" * (n - 1) + b"\n")


class TestNeedsRotation:

    def test_missing_file(self, tmp_path):
        assert needs_rotation(tmp_path / "missing.jsonl", 100) is False

    def test_under_cap(self, tmp_path):
        p = tmp_path / "f.jsonl"
        _write_bytes(p, 50)
        assert needs_rotation(p, 100) is False

    def test_at_cap(self, tmp_path):
        p = tmp_path / "f.jsonl"
        _write_bytes(p, 100)
        assert needs_rotation(p, 100) is True

    def test_over_cap(self, tmp_path):
        p = tmp_path / "f.jsonl"
        _write_bytes(p, 200)
        assert needs_rotation(p, 100) is True


class TestRotate:

    def test_no_op_when_missing(self, tmp_path):
        p = tmp_path / "missing.jsonl"
        assert rotate(p, keep=3) == 0

    def test_creates_first_backup(self, tmp_path):
        p = tmp_path / "f.jsonl"
        p.write_text("v1\n")
        rotate(p, keep=3)
        assert not p.exists()
        assert (tmp_path / "f.jsonl.1").read_text() == "v1\n"

    def test_shifts_existing_backups(self, tmp_path):
        p = tmp_path / "f.jsonl"
        p.write_text("v3\n")
        (tmp_path / "f.jsonl.1").write_text("v2\n")
        (tmp_path / "f.jsonl.2").write_text("v1\n")
        rotate(p, keep=3)
        assert (tmp_path / "f.jsonl.1").read_text() == "v3\n"
        assert (tmp_path / "f.jsonl.2").read_text() == "v2\n"
        assert (tmp_path / "f.jsonl.3").read_text() == "v1\n"

    def test_drops_oldest_beyond_keep(self, tmp_path):
        p = tmp_path / "f.jsonl"
        p.write_text("v4\n")
        (tmp_path / "f.jsonl.1").write_text("v3\n")
        (tmp_path / "f.jsonl.2").write_text("v2\n")
        (tmp_path / "f.jsonl.3").write_text("v1\n")  # Bản này sẽ bị loại khi quá số backup giữ lại.
        rotate(p, keep=3)
        assert (tmp_path / "f.jsonl.1").read_text() == "v4\n"
        assert (tmp_path / "f.jsonl.2").read_text() == "v3\n"
        assert (tmp_path / "f.jsonl.3").read_text() == "v2\n"
        # Bản v1 không còn.
        assert len(list(tmp_path.glob("f.jsonl*"))) == 3

    def test_custom_keep(self, tmp_path):
        p = tmp_path / "f.jsonl"
        p.write_text("live\n")
        rotate(p, keep=1)
        assert (tmp_path / "f.jsonl.1").exists()
        # Luân chuyển tiếp với keep=1: thay .1, bỏ bản cũ nhất.
        p.write_text("live2\n")
        rotate(p, keep=1)
        assert (tmp_path / "f.jsonl.1").read_text() == "live2\n"
        assert not (tmp_path / "f.jsonl.2").exists()


class TestRotateIfNeeded:

    def test_no_rotation_when_under_cap(self, tmp_path):
        p = tmp_path / "f.jsonl"
        _write_bytes(p, 50)
        assert rotate_if_needed(p, max_bytes=100) is False
        assert p.exists()

    def test_rotates_when_over_cap(self, tmp_path):
        p = tmp_path / "f.jsonl"
        _write_bytes(p, 150)
        assert rotate_if_needed(p, max_bytes=100) is True
        assert not p.exists()
        assert (tmp_path / "f.jsonl.1").exists()

    def test_no_op_when_missing(self, tmp_path):
        assert rotate_if_needed(tmp_path / "missing.jsonl", max_bytes=100) is False


class TestBackupHelpers:

    def test_list_backups_empty(self, tmp_path):
        assert list_backups(tmp_path / "f.jsonl") == []

    def test_list_backups_ordered(self, tmp_path):
        p = tmp_path / "f.jsonl"
        (tmp_path / "f.jsonl.1").write_text("a")
        (tmp_path / "f.jsonl.3").write_text("c")  # Cố ý để thiếu một số thứ tự backup.
        bps = list_backups(p, keep=3)
        # Chỉ trả các bản thật sự tồn tại, theo thứ tự .1 rồi .3.
        assert [bp.name for bp in bps] == ["f.jsonl.1", "f.jsonl.3"]

    def test_total_bytes(self, tmp_path):
        p = tmp_path / "f.jsonl"
        p.write_text("hello\n")
        (tmp_path / "f.jsonl.1").write_text("world\n")
        assert total_bytes(p, keep=3) == 12

    def test_purge_backups(self, tmp_path):
        p = tmp_path / "f.jsonl"
        p.write_text("live\n")
        (tmp_path / "f.jsonl.1").write_text("a")
        (tmp_path / "f.jsonl.2").write_text("b")
        removed = purge_backups(p, keep=3)
        assert removed == 2
        assert p.exists()  # Không thay file đang dùng.
        assert not (tmp_path / "f.jsonl.1").exists()
        assert not (tmp_path / "f.jsonl.2").exists()


class TestAuditLogAutoRotate:

    def test_auto_rotates_on_write(self, tmp_hunt_dir):
        path = tmp_hunt_dir / "audit.jsonl"
        # Ghi sẵn vượt trần dung lượng; AuditLog.log() phải luân chuyển trước khi thêm mục mới.
        _write_bytes(path, 1500)
        log = AuditLog(path, max_bytes=1024, keep_backups=3)
        log.log_request(url="https://target.com", method="GET", scope_check="pass")
        assert (tmp_hunt_dir / "audit.jsonl.1").exists()
        assert path.stat().st_size > 0
        # File đang dùng mới chỉ chứa bản ghi vừa thêm.
        with open(path) as f:
            lines = [ln for ln in f if ln.strip()]
        assert len(lines) == 1
        assert json.loads(lines[0])["url"] == "https://target.com"

    def test_no_rotation_under_cap(self, tmp_hunt_dir):
        path = tmp_hunt_dir / "audit.jsonl"
        log = AuditLog(path, max_bytes=10 * 1024, keep_backups=3)
        for i in range(5):
            log.log_request(url=f"https://t{i}.com", method="GET", scope_check="pass")
        assert not (tmp_hunt_dir / "audit.jsonl.1").exists()
        assert len(log.read_all()) == 5


class TestPatternDBAutoRotate:

    def test_auto_rotates_on_save(self, patterns_path, sample_pattern_entry):
        # Lấp file vượt trần bằng một dòng lớn.
        _write_bytes(patterns_path, 800)
        db = PatternDB(patterns_path, max_bytes=512, keep_backups=2)
        result = db.save(sample_pattern_entry)
        assert result is True
        assert patterns_path.with_suffix(".jsonl.1").exists()
        # File đang dùng chỉ có mục mới.
        live = patterns_path.read_text().strip().splitlines()
        assert len(live) == 1


def _writer_proc(path_str: str, count: int, marker: str) -> None:
    """Worker ghi count bản ghi audit vào path."""
    log = AuditLog(path_str, max_bytes=10 * 1024 * 1024, keep_backups=3)
    for i in range(count):
        log.log_request(
            url=f"https://t.com/{marker}/{i}",
            method="GET",
            scope_check="pass",
            session_id=marker,
        )


def _writer_proc_rotating(path_str: str, count: int, marker: str, cap: int, keep: int) -> None:
    """Worker cho stress test luân chuyển; đặt ở cấp module để cơ chế spawn có thể pickle."""
    log = AuditLog(path_str, max_bytes=cap, keep_backups=keep)
    for i in range(count):
        log.log_request(
            url=f"https://t.com/{marker}/{i}",
            method="GET",
            scope_check="pass",
            session_id=marker,
        )


class TestConcurrentWrites:
    """TODO-8: stress test việc nhiều bên cùng nối file theo kiểu HuntJournal/PatternDB."""

    def test_concurrent_audit_writers_no_loss(self, tmp_hunt_dir):
        path = tmp_hunt_dir / "audit.jsonl"
        n_writers = 4
        per_writer = 50
        ctx = mp.get_context("fork") if "fork" in mp.get_all_start_methods() else mp.get_context()
        procs = [
            ctx.Process(target=_writer_proc, args=(str(path), per_writer, f"w{i}"))
            for i in range(n_writers)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=30)
            assert p.exitcode == 0, f"writer {p.pid} crashed: {p.exitcode}"

        # Mỗi dòng phải là JSON hợp lệ và phải thu đủ mọi lần ghi.
        with open(path) as f:
            lines = [ln for ln in f if ln.strip()]
        assert len(lines) == n_writers * per_writer
        seen = {(json.loads(ln)["session_id"], json.loads(ln)["url"]) for ln in lines}
        assert len(seen) == n_writers * per_writer  # Không trùng, không bị cắt mất nội dung.

    def test_concurrent_writes_with_rotation(self, tmp_hunt_dir):
        """Luân chuyển giữa lúc chạy không được làm mất bản ghi của các writer.
        
        Chọn dung lượng để xảy ra vài lần rotation, nhưng keep đủ lớn để chưa loại backup nào. Khi cộng file đang dùng và toàn bộ backup phải thu đủ mọi mục đã ghi.
        """
        path = tmp_hunt_dir / "audit.jsonl"
        n_writers = 3
        per_writer = 60
        # Mỗi mục audit khoảng 200 byte; 180 mục tương đương khoảng 36 KB.
        # Trần 12 KB tạo khoảng ba lần rotation; keep=20 nên không bỏ backup nào.
        cap = 12 * 1024
        keep = 20

        ctx = mp.get_context("fork") if "fork" in mp.get_all_start_methods() else mp.get_context()
        procs = [
            ctx.Process(target=_writer_proc_rotating, args=(str(path), per_writer, f"r{i}", cap, keep))
            for i in range(n_writers)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=30)
            assert p.exitcode == 0

        files = [path] + list_backups(path, keep=keep)
        total = 0
        seen = set()
        for f in files:
            with open(f) as fh:
                for ln in fh:
                    ln = ln.strip()
                    if not ln:
                        continue
                    total += 1
                    rec = json.loads(ln)
                    seen.add((rec["session_id"], rec["url"]))
        # Kiểm tra cơ bản: rotation đã thật sự xảy ra.
        assert len(list_backups(path, keep=keep)) >= 1
        assert total == n_writers * per_writer
        assert len(seen) == n_writers * per_writer


class TestDiskFullPropagation:
    """TODO-8: OSError do hết đĩa phải được trả cho bên gọi, không bị nuốt im lặng."""

    def test_audit_log_propagates_oserror(self, tmp_hunt_dir, monkeypatch):
        path = tmp_hunt_dir / "audit.jsonl"
        log = AuditLog(path)

        real_write = os.write

        def fake_write(fd, data):
            # Mô phỏng ENOSPC bằng lượt ghi trả 0 byte; AuditLog báo lỗi khi ghi thiếu.
            return 0

        monkeypatch.setattr(os, "write", fake_write)
        with pytest.raises(OSError, match="Partial write"):
            log.log_request(url="https://t.com", method="GET", scope_check="pass")
        # Khôi phục cho phần còn lại của phiên kiểm thử.
        monkeypatch.setattr(os, "write", real_write)
