"""Lớp bọc urllib.request.urlopen có kiểm tra đích redirect. urlopen thường tự theo 3xx; mục tiêu độc hại có thể dẫn scanner về metadata cloud 169.254.169.254, localhost hoặc IP private, biến công cụ thành nơi gửi request vào mạng của người vận hành. Lớp này kiểm tra từng bước chuyển hướng; xem finding #8, SECURITY-REVIEW-2026-08-22.md."""
from __future__ import annotations

import ipaddress
import socket
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlparse

_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal"}


def _is_blocked_redirect_target(hostname: str) -> bool:
    if not hostname:
        return True
    if hostname.lower() in ("localhost",) or hostname.lower() in _METADATA_HOSTS:
        return True
    try:
        addr = ipaddress.ip_address(hostname)
    except ValueError:
        try:
            addr = ipaddress.ip_address(socket.gethostbyname(hostname))
        except (socket.gaierror, ValueError):
            return False  # Không phân giải được thì để request thật báo lỗi theo luồng thông thường.
    return (
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr.is_reserved or addr.is_multicast
    )


def _one_hop(req: urllib.request.Request, timeout: float, **kwargs):
    # OpenerDirector.open() dùng phía dưới không nhận keyword context;
    # chỉ urllib.request.urlopen() ở cấp module mới hỗ trợ.
    # Bên gọi truyền context=<ssl.SSLContext> theo cách quen thuộc của urlopen
    # sẽ gặp TypeError nếu chuyển thẳng keyword đó vào open().
    # Thay vào đó, gắn SSL context cho chính opener
    # qua HTTPSHandler, không chuyển nó nguyên dạng cho .open().
    context = kwargs.pop("context", None)
    handlers = [_NoRedirectHandler]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    try:
        return opener.open(req, timeout=timeout, **kwargs)
    except urllib.error.HTTPError as e:
        if e.code in (301, 302, 303, 307, 308):
            # _NoRedirectHandler.redirect_request trả None làm các handler
            # không tiếp tục redirect, và chuỗi xử lý urllib rơi tới
            # HTTPDefaultErrorHandler rồi ném HTTPError
            # thay vì trả response. HTTPError cũng hoạt động như response
            # với status/code và headers, nên trả nó lại cho
            # vòng điều khiển redirect của bên gọi thay vì
            # đẩy ra như ngoại lệ chưa xử lý.
            return e
        raise


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # Không tự theo redirect; safe_urlopen điều khiển từng bước.


def safe_urlopen(req: urllib.request.Request, timeout: float = 10, max_redirects: int = 5,
                 scope_checker=None, **kwargs):
    """Gần giống urllib.request.urlopen(req), nhưng kiểm hostname trước mỗi redirect và chặn private/loopback/link-local/metadata.
    
    Nếu có scope_checker, mỗi URL redirect còn phải trong phạm vi chương trình; host public ngoài scope cũng bị chặn. Nếu không có checker, chỉ áp guard chống SSRF như hành vi mặc định của hàm.
    
    Đối số bổ sung được dùng ở từng hop. Riêng context=<ssl.SSLContext> được _one_hop gắn vào HTTPSHandler vì OpenerDirector.open() không nhận keyword này trực tiếp.
    """
    current = req
    for _ in range(max_redirects + 1):
        resp = _one_hop(current, timeout, **kwargs)
        if resp.status not in (301, 302, 303, 307, 308):
            return resp
        location = resp.headers.get("Location")
        if not location:
            return resp
        next_url = urljoin(current.full_url, location)
        hostname = urlparse(next_url).hostname
        if _is_blocked_redirect_target(hostname):
            raise urllib.error.URLError(
                f"blocked redirect to disallowed host (SSRF guard): {hostname!r}"
            )
        if scope_checker is not None and not scope_checker.is_in_scope(next_url):
            raise urllib.error.URLError(
                f"blocked redirect to out-of-scope host (scope guard): {hostname!r}"
            )
        preserve_body = resp.status in (307, 308)
        current = urllib.request.Request(
            next_url,
            data=current.data if preserve_body else None,
            headers=dict(current.header_items()),
            method=current.get_method() if preserve_body else None,
        )
    raise urllib.error.URLError(f"too many redirects (>{max_redirects})")
