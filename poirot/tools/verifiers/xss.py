#!/usr/bin/env python3
"""Verifier XSS dùng bằng chứng JavaScript thực thi trong browser.

Phản chiếu không đồng nghĩa chạy mã: CSP, escape hoặc luồng chưa tới sink có thể làm payload vô hiệu. Dùng dom_xss_harness.py đưa payload có marker riêng vào Chromium headless; chỉ CONFIRMED khi canary phát qua kênh thực thi như dialog, sink được hook hoặc console. Thiếu Playwright/Chromium thì skipped, không coi là fail, để phần unit test không cần browser.
"""
from __future__ import annotations

from tools.verifiers.base import VerifyResult, confirmed, rejected, skipped, finding_url
from tools import dom_xss_harness

VULN_CLASS = "xss"


def verify(finding: dict, scope_checker=None) -> VerifyResult:
    url = finding_url(finding)
    if not url:
        return skipped(VULN_CLASS, "no url in finding")

    params = finding.get("params") or ([finding["param"]] if finding.get("param") else [])
    timeout_ms = int(finding.get("timeout_ms") or 10000)
    shot = finding.get("screenshot")

    try:
        results = dom_xss_harness.run(url, params, timeout_ms, shot)
    except FileNotFoundError:
        return skipped(VULN_CLASS, "playwright/chromium not installed")
    except ValueError as exc:
        return skipped(VULN_CLASS, f"nothing to test: {exc}")
    except Exception as exc:  # noqa: BLE001
        return skipped(VULN_CLASS, f"browser run failed: {type(exc).__name__}: {exc}")

    fired = [r for r in results if r.severity == dom_xss_harness.CONFIRMED]
    if fired:
        r = fired[0]
        return confirmed(
            VULN_CLASS,
            "payload canary executed in a real headless browser",
            [],
            f"{r.evidence} on param {r.param} via {r.vector}",
        )
    reflected = [r for r in results if r.severity == dom_xss_harness.POSSIBLE]
    note = "reflected but did not execute (likely CSP/escaping)" if reflected else "no reflection/execution"
    return rejected(VULN_CLASS, note, [])
