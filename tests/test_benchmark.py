"""Smoke test cho phép đo recall."""
import socket

from tests.benchmark import score as bench_score


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_verifier_benchmark_recall():
    report = bench_score.run_benchmark(vuln_port=_free_port())
    assert report["counts"]["TP"] > 0
    assert report["counts"]["FN"] == 0, report["results"]["recall"]
    assert report["recall"] == 1.0
    assert report["precision"] is None
    assert report["fp_rate"] is None
