"""safe_urlopen phải từ chối redirect tới địa chỉ private, link-local, loopback và host metadata cloud, ngay cả khi URL ban đầu hợp lệ. Xem finding #8 (MEDIUM), SECURITY-REVIEW-2026-08-22.md."""
import http.server
import os
import ssl
import sys
import threading
import urllib.error
import urllib.request
from unittest.mock import MagicMock, patch

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from tools.safe_http import _is_blocked_redirect_target, safe_urlopen


class TestIsBlockedRedirectTarget:
    def test_blocks_cloud_metadata(self):
        assert _is_blocked_redirect_target("169.254.169.254") is True

    def test_blocks_localhost_variants(self):
        assert _is_blocked_redirect_target("127.0.0.1") is True
        assert _is_blocked_redirect_target("localhost") is True
        assert _is_blocked_redirect_target("::1") is True

    def test_blocks_rfc1918(self):
        assert _is_blocked_redirect_target("10.0.0.5") is True
        assert _is_blocked_redirect_target("192.168.1.1") is True
        assert _is_blocked_redirect_target("172.16.0.1") is True

    def test_allows_public_hostname(self):
        assert _is_blocked_redirect_target("example.com") is False
        assert _is_blocked_redirect_target("8.8.8.8") is False


class TestSafeUrlopenRejectsRedirectToBlockedHost:
    def test_redirect_to_metadata_ip_raises(self):
        req = urllib.request.Request("https://target.example/start")
        with patch("tools.safe_http._one_hop") as mock_hop:
            resp = MagicMock()
            resp.status = 302
            resp.headers = {"Location": "http://169.254.169.254/latest/meta-data/"}
            mock_hop.return_value = resp
            try:
                safe_urlopen(req)
                assert False, "expected a rejection"
            except urllib.error.URLError as e:
                assert "blocked" in str(e).lower() or "ssrf" in str(e).lower()

    def test_redirect_to_public_host_is_followed(self):
        req = urllib.request.Request("https://target.example/start")
        final = MagicMock()
        final.status = 200
        with patch("tools.safe_http._one_hop") as mock_hop:
            redirect_resp = MagicMock()
            redirect_resp.status = 302
            redirect_resp.headers = {"Location": "https://target.example/final"}
            mock_hop.side_effect = [redirect_resp, final]
            result = safe_urlopen(req)
            assert result is final

    def test_too_many_redirects_raises(self):
        req = urllib.request.Request("https://target.example/start")
        loop_resp = MagicMock()
        loop_resp.status = 302
        loop_resp.headers = {"Location": "https://target.example/start"}
        with patch("tools.safe_http._one_hop", return_value=loop_resp):
            try:
                safe_urlopen(req, max_redirects=3)
                assert False, "expected too-many-redirects error"
            except urllib.error.URLError as e:
                assert "redirect" in str(e).lower()


class _RedirectTestHandler(http.server.BaseHTTPRequestHandler):
    """Server HTTP thật tối giản để kiểm tra toàn bộ chuỗi redirect của urllib qua opener.open(), HTTPRedirectHandler và HTTPDefaultErrorHandler. Cố ý không mock _one_hop vì như vậy sẽ che lỗi tương tác của nó với chuỗi này. Xem phần bổ sung finding #8: _NoRedirectHandler.redirect_request trả None khiến urllib ném HTTPError thay vì trả response 3xx như kỳ vọng."""

    def log_message(self, format, *args):
        pass  # Tắt log request để đầu ra test không bị nhiễu.

    def do_GET(self):
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.end_headers()
        elif self.path == "/final":
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/evil-start":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path == "/redirect307":
            self.send_response(307)
            self.send_header("Location", "/final307")
            self.end_headers()
        elif self.path == "/final307":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


class TestSafeUrlopenRealServerRedirects:
    """Dùng server HTTP cục bộ thật và opener urllib thật. Cách này từng phát hiện lỗi nuốt HTTPError; các test mock _one_hop phía trên đi vòng qua toàn bộ chuỗi redirect nên có thể vẫn pass dù _one_hop không hoạt động với server thật."""

    @classmethod
    def setup_class(cls):
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _RedirectTestHandler)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def teardown_class(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def _url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def test_legitimate_redirect_is_followed_to_completion(self):
        # Server test chỉ có địa chỉ loopback, vốn sẽ bị
        # _is_blocked_redirect_target chặn đúng như test bên dưới xác nhận.
        # Vì vậy ở đây chỉ thay quyết định allow/block
        # đã được kiểm tra riêng ở TestIsBlockedRedirectTarget, để tập trung
        # vào điều cần thử: response 3xx thật từ server thật phải đi qua
        # opener.open() và nhánh HTTPError thật rồi
        # theo redirect đến cùng. Không mock _one_hop.
        req = urllib.request.Request(self._url("/start"))
        with patch("tools.safe_http._is_blocked_redirect_target", return_value=False):
            with safe_urlopen(req, timeout=5) as resp:
                assert resp.status == 200
                assert resp.read() == b"ok"

    def test_redirect_to_metadata_ip_is_blocked(self):
        req = urllib.request.Request(self._url("/evil-start"))
        try:
            safe_urlopen(req, timeout=5)
            assert False, "expected a rejection"
        except urllib.error.URLError as e:
            assert "blocked" in str(e).lower() or "ssrf" in str(e).lower()

    def test_307_redirect_preserves_method_and_body(self):
        body = b"race-condition-poc-payload"
        req = urllib.request.Request(
            self._url("/redirect307"),
            data=body,
            method="POST",
            headers={"Content-Type": "text/plain"},
        )
        with patch("tools.safe_http._is_blocked_redirect_target", return_value=False), \
                safe_urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            assert resp.read() == body

    def test_context_kwarg_is_accepted_not_forwarded_to_opener_open(self):
        """Kiểm tra hồi quy khi bên gọi truyền context=<ssl.SSLContext> vào safe_urlopen. tools/learn.py, tools/validate.py và tools/waf_response_analyzer.py kỳ vọng cách dùng giống urllib.request.urlopen(), nhưng OpenerDirector.open() mà _one_hop gọi không nhận keyword context. Chuyển thẳng keyword này qua **kwargs từng gây TypeError: có chỗ nuốt lỗi thành không làm gì, chỗ khác dừng hẳn. Test phải đi qua opener.open() thật tới server cục bộ, không chỉ kiểm tra rằng _one_hop đã được gọi. Phần comment cũ mô tả HTTPS chưa thống nhất với ca HTTP bên dưới; trọng tâm của test là việc truyền context không làm hỏng chuỗi gọi."""
        # Không cần dựng cả server HTTPS thật cho hồi quy này; điều cốt lõi là
        # lời gọi opener.open() bên trong _one_hop không được ném
        # TypeError khi có keyword context. Dùng opener thật
        # với server HTTP thật để xác nhận
        # đường gọi qua build_opener và _one_hop xử lý được
        # context=, thay vì báo lỗi trước khi
        # kết nối mạng được thực hiện.
        ctx = ssl.create_default_context()
        req = urllib.request.Request(self._url("/final"))
        with safe_urlopen(req, timeout=5, context=ctx) as resp:
            assert resp.status == 200
            assert resp.read() == b"ok"
