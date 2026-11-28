"""Kiểm tra hồi quy nhánh cài/gỡ standalone với Bash 3.2.

Trong bối cảnh bản nguồn, Bash 3.2 thường là /bin/bash trên macOS. Khi bật set -u, mở rộng mảng rỗng có thể gây lỗi unbound variable. install.sh và uninstall.sh có mảng tiền tố lệnh rỗng khi thư mục bin ghi được, khiến --agent standalone dừng trước lúc cài. Nguồn nêu lỗi install_cmd[@]: unbound variable ở dòng 283.

Test chạy script thật với bin tạm để tránh bỏ sót hồi quy khi máy phát triển dùng Bash 4 trở lên.
"""

import os
import shutil
import subprocess

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash not available")


def _run(script, args, bin_dir):
    env = {
        **os.environ,
        "POIROTER_BIN_DIR": str(bin_dir),
        "POIROTER_SKIP_DEPS": "1",
    }
    return subprocess.run(
        [BASH, os.path.join(REPO, script), *args],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=120,
    )


def test_standalone_install_succeeds(tmp_path):
    bin_dir = tmp_path / "bin"
    proc = _run("install.sh", ["--agent", "standalone"], bin_dir)

    assert "unbound variable" not in proc.stderr, proc.stderr
    assert proc.returncode == 0, proc.stderr
    assert (bin_dir / "poirot").is_symlink()


def test_standalone_install_links_to_engine(tmp_path):
    bin_dir = tmp_path / "bin"
    _run("install.sh", ["--agent", "standalone"], bin_dir)
    assert os.path.realpath(bin_dir / "poirot") == \
        os.path.realpath(os.path.join(REPO, "poirot", "engine.py"))


def test_standalone_install_is_idempotent(tmp_path):
    bin_dir = tmp_path / "bin"
    _run("install.sh", ["--agent", "standalone"], bin_dir)
    proc = _run("install.sh", ["--agent", "standalone"], bin_dir)
    assert proc.returncode == 0, proc.stderr
    assert (bin_dir / "poirot").is_symlink()


def test_standalone_uninstall_removes_the_command(tmp_path):
    bin_dir = tmp_path / "bin"
    _run("install.sh", ["--agent", "standalone"], bin_dir)
    assert (bin_dir / "poirot").is_symlink()

    proc = _run("uninstall.sh", ["--agent", "standalone", "--yes"], bin_dir)
    assert "unbound variable" not in proc.stderr, proc.stderr
    assert proc.returncode == 0, proc.stderr
    assert not (bin_dir / "poirot").exists()


@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh", "install_tools.sh"])
def test_scripts_parse_under_bash(script):
    proc = subprocess.run([BASH, "-n", os.path.join(REPO, script)],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_empty_array_expansion_idiom_survives_nounset():
    """Cố định cách viết cần bảo vệ: Bash 3.2 từ chối nó nếu thiếu điều kiện xử lý mảng rỗng."""
    broken = subprocess.run(
        [BASH, "-c", 'set -euo pipefail; a=(); "${a[@]}" true'],
        capture_output=True, text=True,
    )
    fixed = subprocess.run(
        [BASH, "-c", 'set -euo pipefail; a=(); ${a[@]+"${a[@]}"} true'],
        capture_output=True, text=True,
    )
    # Bash 4+ chạy được cả hai cách; Bash 3.2 chỉ chạy được cách đã có bảo vệ.
    assert fixed.returncode == 0, fixed.stderr
    if broken.returncode != 0:
        assert "unbound variable" in broken.stderr


def test_guarded_expansion_still_passes_a_non_empty_prefix():
    proc = subprocess.run(
        [BASH, "-c", 'set -euo pipefail; a=(echo); ${a[@]+"${a[@]}"} marker'],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "marker"
