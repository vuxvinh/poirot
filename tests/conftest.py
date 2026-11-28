"""Các fixture dùng chung cho kiểm thử hunt memory và bộ kiểm tra phạm vi. Fixture chuẩn bị dữ liệu hoặc môi trường tạm cho bài test."""

import json
import os
import sys
import pytest

# Thêm các thư mục cần import để test dùng được cả tên tools.foo lẫn foo.
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PKG_ROOT = os.path.join(REPO_ROOT, "poirot")
TOOLS_ROOT = os.path.join(PKG_ROOT, "tools")
for path in (PKG_ROOT, TOOLS_ROOT):
    if path not in sys.path:
        sys.path.insert(0, path)

from memory.schemas import CURRENT_SCHEMA_VERSION


@pytest.fixture
def tmp_hunt_dir(tmp_path):
    """Tạo cấu trúc thư mục hunt-memory tạm thời cho bài test."""
    hunt_dir = tmp_path / "hunt-memory"
    hunt_dir.mkdir()
    (hunt_dir / "targets").mkdir()
    return hunt_dir


@pytest.fixture
def journal_path(tmp_hunt_dir):
    """Đường dẫn tới journal.jsonl tạm thời."""
    return tmp_hunt_dir / "journal.jsonl"


@pytest.fixture
def patterns_path(tmp_hunt_dir):
    """Đường dẫn tới patterns.jsonl tạm thời."""
    return tmp_hunt_dir / "patterns.jsonl"


@pytest.fixture
def sample_journal_entry():
    """Một bản ghi journal dạng dict hợp lệ."""
    return {
        "ts": "2026-03-24T21:00:00Z",
        "target": "target.com",
        "action": "hunt",
        "vuln_class": "idor",
        "endpoint": "/api/v2/users/{id}/orders",
        "result": "confirmed",
        "severity": "high",
        "payout": 1500,
        "technique": "numeric_id_swap_with_put_method",
        "notes": "v1 had auth, v2 missing ownership check on PUT",
        "tags": ["api_version_diff", "method_swap"],
        "schema_version": CURRENT_SCHEMA_VERSION,
    }


@pytest.fixture
def sample_pattern_entry():
    """Một bản ghi mẫu nhận diện lỗi dạng dict hợp lệ."""
    return {
        "ts": "2026-03-24T21:00:00Z",
        "target": "target.com",
        "vuln_class": "idor",
        "technique": "numeric_id_swap_with_put_method",
        "tech_stack": ["express", "postgresql"],
        "endpoint": "/api/v2/users/{id}/orders",
        "payout": 1500,
        "schema_version": CURRENT_SCHEMA_VERSION,
    }


@pytest.fixture
def sample_target_profile():
    """Một hồ sơ mục tiêu dạng dict hợp lệ."""
    return {
        "target": "target.com",
        "first_hunted": "2026-03-01T10:00:00Z",
        "last_hunted": "2026-03-24T21:00:00Z",
        "tech_stack": ["next.js", "graphql", "postgresql", "aws"],
        "scope_snapshot": {
            "in_scope": ["*.target.com", "api.target.com"],
            "out_of_scope": ["blog.target.com"],
            "excluded_classes": ["dos"],
            "fetched_at": "2026-03-24T20:00:00Z",
        },
        "tested_endpoints": [],
        "untested_endpoints": ["/api/v2/users/{id}/export"],
        "findings": [],
        "hunt_sessions": 3,
        "total_time_minutes": 120,
        "schema_version": CURRENT_SCHEMA_VERSION,
    }


@pytest.fixture
def scope_domains():
    """Danh sách phạm vi được phép chuẩn dùng trong kiểm thử."""
    return ["*.target.com", "api.target.com", "target.com"]


@pytest.fixture
def scope_excluded():
    """Danh sách loại trừ khỏi phạm vi chuẩn dùng trong kiểm thử."""
    return ["blog.target.com", "status.target.com"]
