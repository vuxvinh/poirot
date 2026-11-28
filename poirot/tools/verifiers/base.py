#!/usr/bin/env python3
"""Thành phần nền dùng chung cho verifier theo quy tắc.

Candidate chưa được xác nhận cho tới khi verifier tái hiện với bằng chứng phù hợp; kết quả là boolean cùng trace request/response, không phải điểm tự tin của AI. Phần này cung cấp hạ tầng, fetch một hop và các kiểm tra guard; cách chứng minh riêng từng nhóm nằm ở module bên cạnh.
"""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field, asdict
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

# Ưu tiên CA bundle certifi nếu có, không tắt xác minh chứng chỉ.
_SSL_CTX = ssl.create_default_context()
try:  # pragma: no cover - depends on local install
    import certifi

    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except ImportError:
    _SSL_CTX = ssl.create_default_context()

USER_AGENT = "poirot/verifier"


@dataclass
class HttpExchange:
    """Một cặp request/response trong trace dùng để tái hiện."""

    method: str
    url: str
    status: int | None
    request_headers: dict
    response_headers: dict
    response_snippet: str
    elapsed_ms: float
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class VerifyResult:
    """Kết quả verifier. confirmed=True nghĩa là tiêu chí kiểm chứng đã đạt và có trace để đối chiếu. skipped=True nghĩa là chưa chạy/kiểm được do thiếu dependency, credential hoặc dữ liệu OOB; không coi là pass hay fail, finding vẫn chưa xác minh."""

    confirmed: bool
    vuln_class: str
    oracle: str
    trace: list[HttpExchange] = field(default_factory=list)
    evidence: str = ""
    error: str | None = None
    skipped: bool = False

    def to_dict(self) -> dict:
        return {
            "confirmed": self.confirmed,
            "vuln_class": self.vuln_class,
            "oracle": self.oracle,
            "evidence": self.evidence,
            "error": self.error,
            "skipped": self.skipped,
            "trace": [x.to_dict() for x in self.trace],
        }


def confirmed(vuln_class: str, oracle: str, trace: list[HttpExchange], evidence: str) -> VerifyResult:
    return VerifyResult(True, vuln_class, oracle, trace, evidence)


def rejected(vuln_class: str, oracle: str, trace: list[HttpExchange], evidence: str = "") -> VerifyResult:
    return VerifyResult(False, vuln_class, oracle, trace, evidence or "oracle did not fire")


def skipped(vuln_class: str, reason: str) -> VerifyResult:
    return VerifyResult(False, vuln_class, reason, [], "", error=reason, skipped=True)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Không tự theo redirect; verifier tự xét response 3xx và Location."""

    def redirect_request(self, *args, **kwargs):  # noqa: D401
        return None


def _opener(context: ssl.SSLContext | None):
    handlers: list = [_NoRedirect]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)


def fetch(
    url: str,
    *,
    method: str = "GET",
    headers: dict | None = None,
    data: bytes | None = None,
    timeout: float = 15.0,
    scope_checker=None,
    note: str = "",
    max_body: int = 65536,
) -> tuple[HttpExchange, bytes]:
    """Fetch đúng một hop, trả mục trace và body, không theo redirect. Khi có scope_checker, URL ngoài phạm vi bị từ chối trước mở socket. Bên gọi vẫn phải xét đích ban đầu và các guard phù hợp; không theo redirect chỉ chặn đường SSRF qua chuyển hướng."""
    headers = dict(headers or {})
    headers.setdefault("User-Agent", USER_AGENT)

    if scope_checker is not None and not scope_checker.is_in_scope(url):
        ex = HttpExchange(method, url, None, headers, {}, "", 0.0,
                          note or "blocked: out of scope")
        return ex, b""

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = _opener(_SSL_CTX)
    start = time.perf_counter()
    status: int | None
    resp_headers: dict = {}
    body = b""
    try:
        resp = opener.open(req, timeout=timeout)
        status = getattr(resp, "status", None) or resp.getcode()
        resp_headers = dict(resp.headers.items())
        body = resp.read(max_body)
    except urllib.error.HTTPError as exc:
        # HTTPError cũng là response, kể cả 3xx khi bị ngăn theo redirect.
        status = exc.code
        try:
            resp_headers = dict(exc.headers.items())
        except Exception:  # noqa: BLE001
            resp_headers = {}
        try:
            body = exc.read(max_body)
        except Exception:  # noqa: BLE001
            body = b""
    except Exception as exc:  # noqa: BLE001 - a dead host shouldn't crash the sweep
        elapsed = (time.perf_counter() - start) * 1000
        ex = HttpExchange(method, url, None, headers, {}, "", elapsed,
                          note or f"{type(exc).__name__}: {exc}")
        return ex, b""

    elapsed = (time.perf_counter() - start) * 1000
    snippet = body[:2048].decode("utf-8", "replace")
    ex = HttpExchange(method, url, status, headers, resp_headers, snippet, elapsed, note)
    return ex, body


def set_param(url: str, param: str, value: str) -> str:
    """Trả URL có query param được đặt thành value, giữ các phần khác."""
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    query[param] = [value]
    return urlunparse(parsed._replace(query=urlencode(query, doseq=True)))


def finding_url(finding: dict) -> str:
    """Lấy URL cần thử từ trường url hoặc endpoint trong dict finding."""
    return str(finding.get("url") or finding.get("endpoint") or "").strip()
