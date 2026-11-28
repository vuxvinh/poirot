"""Ngăn tài liệu đưa ra lệnh trỏ tới script không tồn tại.

Tài liệu có nhiều đoạn shell để sao chép vào terminal, nhất là lúc người dùng cần cài công cụ thiếu. Nếu đường dẫn sai, họ sẽ gặp No such file or directory ngay khi đang cần hướng dẫn.

Repo có bố trí hỗn hợp: install_tools.sh ở gốc, còn phần lớn công cụ trong poirot/tools/, thường được tài liệu viết ngắn thành tools/. Test kiểm tra đường dẫn trong lệnh có thể gọi như bash foo.sh hoặc ./foo.sh có khớp file thật theo quy ước tiền tố hoặc tại gốc repo hay không.

Không kiểm tra thư mục được tạo lúc chạy, chẳng hạn poirot/memory/leads/ do lead_board.py tạo ở lần ingest đầu: việc thư mục đó chưa tồn tại trong checkout là bình thường.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]

DOCS = [
    "AGENTS.md", "CLAUDE.md", "README.md",
    "docs/reference/CLI-GUIDE.md",
    *sorted(str(p.relative_to(REPO)) for p in (REPO / "commands").glob("*.md")),
]

# Nhận diện bash foo.sh, ./foo.sh và sh foo.sh, có thể kèm đường dẫn phía trước.
CMD = re.compile(r'(?:^|[`$\s(])(?:ba)?sh\s+(?P<p>[A-Za-z0-9_./-]+\.(?:sh|py))(?P<flags>\s+-{1,2}[A-Za-z-]+)*')
BARE = re.compile(r'(?:^|[`$\s(])\./(?P<p>[A-Za-z0-9_./-]+\.(?:sh|py))')

# Các tiền tố dùng trong tài liệu và vị trí trên đĩa mà chúng có thể tương ứng.
PREFIX_ROOTS = [Path(""), Path("poirot")]


def _code_lines(path: Path):
    """Lần lượt trả (số dòng, nội dung) cho dòng trong code fence và inline code."""
    for i, line in enumerate(path.read_text(errors="ignore").splitlines(), 1):
        yield i, line


def _resolves(rel: str) -> bool:
    """Đường dẫn script trong tài liệu có tồn tại theo quy ước tiền tố không?"""
    rel = rel.lstrip("./")
    # Đường dẫn tuyệt đối có thể được script sinh khi chạy, chẳng hạn bản sửa
    # _dep_hint; chỉ tin đường dẫn đó nếu nó vẫn nằm trong repo này.
    if rel.startswith("/"):
        try:
            rel = str(Path(rel).relative_to(REPO))
        except ValueError:
            return True  # Nằm ngoài repo nên không thuộc phần test này cần khẳng định.
    for root in PREFIX_ROOTS:
        if (REPO / root / rel).is_file():
            return True
    return False


@pytest.mark.parametrize("doc", DOCS, ids=lambda d: Path(d).name)
def test_documented_shell_commands_resolve(doc: str):
    path = REPO / doc
    if not path.is_file():
        pytest.skip(f"{doc} not present")

    broken: list[str] = []
    for lineno, line in _code_lines(path):
        for pat in (CMD, BARE):
            for m in pat.finditer(line):
                rel = m.group("p")
                if not _resolves(rel):
                    broken.append(f"{doc}:{lineno}: {line.strip()}")

    assert not broken, "documented command points at a non-existent script:\n" + "\n".join(broken)


def test_command_docs_do_not_invoke_missing_installers():
    """Command phải dùng công cụ hiện có, không gọi bộ cài vắng trong poirot."""
    assert (REPO / "pyproject.toml").is_file()

    offenders = []
    for path in sorted((REPO / "commands").glob("*.md")):
        for lineno, line in _code_lines(path):
            if re.search(r'(?:(?:ba)?sh\s+(?:tools/)?|\./)install(?:_tools)?\.sh', line):
                offenders.append(f"{path.name}:{lineno}")
    assert not offenders, f"command docs invoke an installer absent from poirot: {offenders}"
