"""Kiểm tra cách Bash mở rộng mảng khi bật nounset."""

import shutil
import subprocess

import pytest

BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash not available")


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
