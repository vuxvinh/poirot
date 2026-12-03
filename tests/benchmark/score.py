#!/usr/bin/env python3
"""Đo recall của bộ xác minh. Precision chưa được đo."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import time

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from tools.validate_core import verify_finding_programmatic  # noqa: E402
from tests.benchmark import cases as bench_cases  # noqa: E402


def _wait_port(host: str, port: int, timeout: float = 8.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.5)
            if s.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.1)
    return False


def _confirmed(finding: dict) -> tuple[bool, dict]:
    """Chạy cổng xác minh thật; confirmed nghĩa là có validated_finding đủ điều kiện chuyển sang bước báo cáo."""
    res = verify_finding_programmatic(finding, log_research=False)
    return res.get("status") == "validated_finding", res


def run_benchmark(host: str = "127.0.0.1",
                  vuln_port: int = 8097) -> dict:
    flag = f"FLAG{{{secrets.token_hex(8)}}}"
    env = dict(os.environ, POIROT_QUIET="1")
    vuln = subprocess.Popen(
        [sys.executable, os.path.join(_REPO, "tests", "benchmark", "vuln_target.py")],
        env={**env, "BENCH_HOST": host, "BENCH_PORT": str(vuln_port), "BENCH_FLAG": flag},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    results = {"recall": []}
    try:
        if not _wait_port(host, vuln_port):
            raise RuntimeError("benchmark targets failed to start")

        vbase = f"http://{host}:{vuln_port}"

        for case in bench_cases.recall_cases(vbase, flag):
            ok, res = _confirmed(case["finding"])
            results["recall"].append({
                "name": case["name"], "confirmed": ok,
                "oracle": res.get("verifier", {}).get("oracle"),
                "verdict": "TP" if ok else "FN",
            })
    finally:
        vuln.terminate()
        try:
            vuln.wait(timeout=5)
        except subprocess.TimeoutExpired:
            vuln.kill()
            vuln.wait()

    tp = sum(1 for r in results["recall"] if r["verdict"] == "TP")
    fn = sum(1 for r in results["recall"] if r["verdict"] == "FN")
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    return {
        "flag": flag,
        "counts": {"TP": tp, "FN": fn, "FP": None, "TN": None},
        "precision": None,
        "recall": round(recall, 4),
        "fp_rate": None,
        "unverified_reaching_report": None,
        "results": results,
    }


def _print_board(report: dict) -> None:
    c = report["counts"]
    print("\n=== VERIFIER BENCHMARK ===")
    print(f"  flag: {report['flag']}")
    print("\n  RECALL (vulnerable target — must confirm):")
    for r in report["results"]["recall"]:
        mark = "✓" if r["confirmed"] else "✗ MISS"
        print(f"    [{r['verdict']}] {mark:>6} {r['name']:<20} {r.get('oracle','')}")
    print(f"  TP={c['TP']} FN={c['FN']} recall={report['recall']}")
    print("  Precision và tỷ lệ báo nhầm chưa được đo.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Verifier recall benchmark")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--vuln-port", type=int, default=8097)
    args = ap.parse_args(argv)

    report = run_benchmark(vuln_port=args.vuln_port)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_board(report)
    return 0 if report["counts"]["TP"] > 0 and report["counts"]["FN"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
