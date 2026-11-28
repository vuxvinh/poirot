"""Kiểm tra hồi quy cách install.sh tìm file nguồn.

Repo có skills/, commands/, rules/, scripts/, hooks/ ở gốc, nhưng agents/, tools/, mcp/ nằm trong poirot/. Script cũ dùng glob tương đối từ gốc nên agents/*.md không khớp. Bash giữ glob không khớp như chuỗi nguyên văn; vòng copy bỏ qua mà script vẫn trả mã 0, làm thiếu chín agent nhưng không cảnh báo. mcp/tools gặp vấn đề tương tự; chạy script bằng đường dẫn tuyệt đối từ thư mục khác còn khiến mọi đường nguồn tương đối bị sai.

Test chạy script thật từ cwd không liên quan và kiểm tra trường hợp không có file khớp phải báo lỗi rõ thay vì giả thành công.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
INSTALL = REPO / "install.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash not available")

# install_opencode dùng OPENCODE_CONFIG_DIR, nên có thể cho script thật cài vào
# thư mục tạm thay vì ~/.config/opencode của người dùng.
AGENTS_SRC = REPO / ("poirot/agents" if (REPO / "poirot/agents").is_dir() else "agents")


def run_install(args, cwd, env=None):
    return subprocess.run(
        [BASH, str(INSTALL), *args],
        cwd=str(cwd),
        env={**os.environ, "POIROT_SKIP_DEPS": "1", **(env or {})},
        capture_output=True,
        text=True,
        timeout=180,
    )


def extract_function(name: str) -> str:
    """Trích một hàm shell từ install.sh để kiểm thử riêng.
    
    Bỏ newline cuối vì bên gọi sẽ ghép thêm câu lệnh. Dấu chấm phẩy đứng riêng ở dòng tiếp sau dấu đóng hàm gây lỗi cú pháp Bash.
    """
    text = INSTALL.read_text()
    start = text.index(f"{name}()")
    end = text.index("\n}\n", start) + 3
    return text[start:end].rstrip()


# ── Lỗi đã báo: các agent bị bỏ qua mà không cảnh báo ──

def test_agents_install_when_run_from_unrelated_cwd(tmp_path):
    """Kiểm tra chính: agent vẫn phải được cài khi cwd khác gốc repo."""
    cfg = tmp_path / "cfg"
    proc = run_install(["--agent", "opencode"], cwd=tmp_path, env={"OPENCODE_CONFIG_DIR": str(cfg)})

    assert proc.returncode == 0, proc.stderr
    expected = sorted(p.name for p in AGENTS_SRC.glob("*.md"))
    assert expected, "no agent .md files found in the source tree"
    installed = sorted(p.name for p in (cfg / "agents").glob("*.md"))
    assert installed == expected, f"agents mismatch: {installed} != {expected}"


def test_skills_and_commands_install_from_unrelated_cwd(tmp_path):
    """Kiểm tra độc lập với cwd cho hai thư mục trước đây vốn đã cài được."""
    cfg = tmp_path / "cfg"
    proc = run_install(["--agent", "opencode"], cwd=tmp_path, env={"OPENCODE_CONFIG_DIR": str(cfg)})

    assert proc.returncode == 0, proc.stderr
    assert len(list((cfg / "skills").iterdir())) == len(list((REPO / "skills").iterdir()))
    assert len(list((cfg / "commands").glob("*.md"))) == len(list((REPO / "commands").glob("*.md")))


def test_install_is_idempotent(tmp_path):
    """Chạy lại không được gây lỗi hoặc tạo mục trùng."""
    cfg = tmp_path / "cfg"
    env = {"OPENCODE_CONFIG_DIR": str(cfg)}
    first = run_install(["--agent", "opencode"], cwd=tmp_path, env=env)
    second = run_install(["--agent", "opencode"], cwd=tmp_path, env=env)

    assert first.returncode == 0, first.stderr
    assert second.returncode == 0, second.stderr
    expected = sorted(p.name for p in AGENTS_SRC.glob("*.md"))
    assert sorted(p.name for p in (cfg / "agents").glob("*.md")) == expected


# ── Cổng chặn để lỗi không âm thầm quay lại ──

def test_empty_source_dir_fails_loudly(tmp_path):
    """Glob không khớp file nào phải trả mã khác 0, không được báo thành công.
    
    Tái hiện lỗi gốc bằng repo có thư mục agents/ nhưng không có .md. Trước bản sửa, script vẫn in Done và trả 0.
    """
    fake = tmp_path / "repo"
    (fake / "poirot/agents").mkdir(parents=True)
    for name in ("skills", "commands"):
        (fake / name).symlink_to(REPO / name)
    shutil.copy2(INSTALL, fake / INSTALL.name)

    cfg = tmp_path / "cfg"
    proc = subprocess.run(
        [BASH, str(fake / "install.sh"), "--agent", "opencode"],
        cwd=str(tmp_path), env={**os.environ, "OPENCODE_CONFIG_DIR": str(cfg)},
        capture_output=True, text=True, timeout=180,
    )

    assert proc.returncode != 0, f"empty agents/ should fail, got 0:\n{proc.stdout}"
    assert "No agent found" in proc.stderr, proc.stderr


@pytest.mark.parametrize("fn", ["copy_files", "copy_tree_items"])
def test_copy_helpers_warn_on_empty_glob(fn, tmp_path):
    """Chính helper cũng phải từ chối glob không khớp file nào."""
    dest = tmp_path / fn
    proc = subprocess.run(
        [BASH, "-c", f'set -euo pipefail\n{extract_function(fn)}\n{fn} "definitely/not/here/*.md" "{dest}" "widget"'],
        cwd=str(tmp_path), capture_output=True, text=True, timeout=30,
    )

    assert proc.returncode != 0, f"{fn} returned 0 for an unmatched glob"
    assert "No widget found" in proc.stderr, proc.stderr


# ── resolve_src: khai báo cách xử lý bố trí hỗn hợp tại một nơi ──

def test_resolve_src_prefers_first_existing_candidate(tmp_path):
    root = tmp_path / "root"
    nested = root / "poirot/agents"
    nested.mkdir(parents=True)
    fn = extract_function("resolve_src")

    out = subprocess.run(
        [BASH, "-c", f'set -euo pipefail\n{fn}\nresolve_src "agents" "agents" "poirot/agents"'],
        cwd=str(root), capture_output=True, text=True, timeout=30,
    )
    assert out.stdout.strip() == "poirot/agents", out.stdout

    (root / "agents").mkdir()
    out2 = subprocess.run(
        [BASH, "-c", f'set -euo pipefail\n{fn}\nresolve_src "agents" "agents" "poirot/agents"'],
        cwd=str(root), capture_output=True, text=True, timeout=30,
    )
    assert out2.stdout.strip() == "agents", out2.stdout


def test_resolve_src_falls_back_when_nothing_exists(tmp_path):
    """Không tìm thấy: in đường dẫn kiểu cũ ra stdout và trả mã khác 0."""
    fn = extract_function("resolve_src")
    out = subprocess.run(
        [BASH, "-c", f'{fn}\nresolve_src "agents" "agents" "poirot/agents" || true'],
        cwd=str(tmp_path), capture_output=True, text=True, timeout=30,
    )
    assert out.stdout.strip() == "agents", out.stdout


# ── Kiểm tra tĩnh để tránh đưa lại đường nguồn gán cứng theo gốc ──

def test_no_bare_root_relative_agents_glob():
    """Không được đưa nguyên chuỗi agents/*.md sai vị trí trở lại. Nó chỉ tình cờ đúng với repo bố trí phẳng; ở bố trí hiện tại sẽ âm thầm không cài gì."""
    for line in INSTALL.read_text().splitlines():
        code = line.split(" #", 1)[0]
        if not code.strip() or code.strip().startswith("#"):
            continue
        assert '"agents/*.md"' not in code, f"root-relative agents glob reintroduced: {line.strip()}"


def test_every_resolved_src_is_used():
    """AGENTS_SRC và MCP_SRC phải vừa được định nghĩa vừa thật sự sử dụng.
    
    Biến đã resolve nhưng không dùng là mã chết, tạo cảm giác đã xử lý đường dẫn nhưng không thay đổi kết quả. Không kiểm tools/ ở đây vì install.sh chỉ nhắc đường đó trong comment.
    """
    text = INSTALL.read_text()
    for var in ("AGENTS_SRC", "MCP_SRC"):
        assert f'{var}="$(resolve_src' in text, f"{var} is never resolved"
        assert text.count(var) >= 2, f"{var} resolved but never used"
    assert "TOOLS_SRC" not in text, "TOOLS_SRC is dead code — install.sh never reads tools/"


def test_script_anchors_to_its_own_directory():
    """Lệnh neo cwd phải chạy ở cấp script trước mọi thao tác copy.
    
    Chỉ tìm chuỗi BASH_SOURCE[0] là chưa đủ: script cũ đã có nó trong install_standalone nhưng chỉ bảo vệ nhánh đó. Phải có chính lệnh cd và nó phải đứng trước phần chọn nhánh --agent.
    """
    text = INSTALL.read_text()
    anchor = text.index('cd "$SCRIPT_DIR"') if 'cd "$SCRIPT_DIR"' in text else -1
    assert anchor != -1, "install.sh never cds to its own directory"

    dispatch = text.index('case "$AGENT" in')
    assert anchor < dispatch, "the cwd anchor runs after --agent dispatch, so most paths stay cwd-relative"
