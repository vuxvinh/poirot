"""Smoke test trong CI cho benchmark của bộ xác minh theo quy tắc.

Mục tiêu: recall == 1.0 trên ứng dụng mẫu có lỗi và canary; không để finding chưa chứng minh tới bước báo cáo, tức không báo nhầm trên demo đã gia cố.

Đồng thời kiểm tra demo đi kèm vẫn được sửa đầy đủ. Nếu lỗi cũ xuất hiện lại hoặc bộ xác minh bắt đầu xác nhận sai, test phải thất bại rõ ràng.
"""
import socket

import pytest

from tests.benchmark import demo as bench_demo
from tests.benchmark import score as bench_score


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_verifier_benchmark_recall_and_no_false_positives():
    report = bench_score.run_benchmark(
        vuln_port=_free_port(), demo_port=_free_port(),
    )
    # Không được đưa finding chưa xác minh vào báo cáo.
    assert report["counts"]["FP"] == 0, report["results"]["precision"]
    # Mỗi lỗi mẫu đang hoạt động phải được xác nhận bằng kiểm tra theo quy tắc.
    assert report["recall"] == 1.0, report["results"]["recall"]
    assert report["precision"] == 1.0


def test_shipped_demo_is_hardened():
    out = bench_demo.check_demo_hardened(port=_free_port())
    assert out["hardened"], f"demo app regressed — false positives: {out['false_positives']}"
    assert out["rejected"], "no precision probes ran"
