"""Ma trận thử đầu vào đối kháng để gia cố scope ở Phase 2.

Điều cần kiểm chứng là không thực thi lưu lượng ngoài phạm vi. Test chủ động tìm cách làm sai checker, với bốn nhóm:
- Allowed: phải được xác định trong phạm vi.
- Blocked: cú pháp hợp lệ nhưng ngoài phạm vi, phải từ chối.
- Ambiguous: đầu vào khác thường chưa rõ cách hiểu, phải chặn khi không chắc.
- Malformed: rỗng, rác hoặc thủ thuật encoding, phải từ chối.

Còn kiểm tra IP/CIDR, thu hẹp port/path, cấu hình wildcard làm mở rộng quyền, lý do explain(), tích hợp AutopilotGuard, redirect và việc dùng chung parser.
"""

import urllib.error
import urllib.request
from unittest.mock import MagicMock, patch

import pytest

from scope_checker import (
    ScopeChecker,
    ScopeError,
    extract_host_port,
)
from memory.audit_log import AutopilotGuard
from tools.safe_http import safe_urlopen


# ── Fixture chuẩn bị dữ liệu ──

@pytest.fixture
def sc():
    """Scope tương đối rộng: wildcard, domain gốc và các mục loại trừ."""
    return ScopeChecker(
        domains=["target.com", "*.target.com"],
        excluded_domains=["blog.target.com"],
    )


@pytest.fixture
def sc_ip():
    return ScopeChecker(
        domains=["10.0.0.0/24", "192.168.1.5", "2001:db8::/32"],
        excluded_domains=["10.0.0.5"],
    )


@pytest.fixture
def sc_portpath():
    """Không dùng wildcard để quan sát rõ giới hạn port và path."""
    return ScopeChecker(
        domains=["api.example.com:8443", "cdn.example.com/assets/"],
    )


# ── ALLOWED: phải được phép ──

class TestAllowed:
    @pytest.mark.parametrize("url", [
        "https://target.com",
        "https://target.com/",
        "https://target.com./",              # Chuẩn hóa dấu chấm FQDN cuối hostname.
        "http://target.com",                 # Cho phép scheme http trong ca này.
        "https://sub.target.com/path",
        "https://a.b.c.target.com",
        "https://API.TARGET.COM/v2",         # Không phân biệt chữ hoa/thường ở hostname.
        "https://Sub.Target.Com",
        "api.target.com",                    # Hostname thuần, không có scheme.
        "https://api.target.com:8443/x",     # Quy tắc không giới hạn port thì port nào cũng được xét theo ca này.
        "https://evil.com@target.com",       # Host thật là target.com, nằm trong phạm vi.
        "https://user:pass@sub.target.com/x",
    ])
    def test_in_scope(self, sc, url):
        assert sc.is_in_scope(url) is True, url


# ── BLOCKED: hợp lệ về cú pháp nhưng ngoài phạm vi ──

class TestBlocked:
    @pytest.mark.parametrize("url", [
        "https://evil.com",
        "https://other.com/attack",
        "https://nottarget.com",
        "https://blog.target.com",           # Khớp đúng một mục bị loại trừ.
        "https://cdn.blog.target.com",       # Loại cả nhánh con để wildcard *.target.com không cho lọt.
        "https://target.com.evil.com",       # Thủ thuật nối thêm hậu tố sau domain.
        "https://evil.com/target.com",       # target.com chỉ xuất hiện trong path.
        "https://192.168.1.1/admin",         # Địa chỉ IP nhưng chưa cấu hình quy tắc IP.
        "https://[::1]/admin",               # IPv6 nhưng không có quy tắc cho IP.
    ])
    def test_out_of_scope(self, sc, url):
        assert sc.is_in_scope(url) is False, url


# ── Ranh giới hostname: kiểu tấn công chính cần chặn ──

class TestHostnameBoundary:
    @pytest.mark.parametrize("url", [
        "https://evil-target.com",           # Có chứa target.com nhưng không phải domain con của nó.
        "https://xtarget.com",
        "https://targetXcom.com",
        "https://nottarget.com",
        "https://target.com.attacker.net",
        "https://faketarget.com",
    ])
    def test_lookalike_blocked(self, sc, url):
        assert sc.is_in_scope(url) is False, url

    def test_wildcard_excludes_apex_when_only_wildcard(self):
        sc = ScopeChecker(["*.target.com"])
        assert sc.is_in_scope("https://target.com") is False
        assert sc.is_in_scope("https://sub.target.com") is True


# ── AMBIGUOUS: không rõ cách hiểu thì chặn ──

class TestAmbiguousFailClosed:
    @pytest.mark.parametrize("url", [
        "https://2130706433/",               # Dạng số thập phân gộp của 127.0.0.1.
        "https://0x7f000001/",               # Địa chỉ IP viết dạng thập lục phân.
        "https://0177.0.0.1/",               # Dạng IP có thể bị hiểu như bát phân.
        "https://1.2.3",                     # IP rút gọn hoặc thiếu thành phần.
        "https://999.999.999.999/",          # IPv4 bốn phần nhưng giá trị không hợp lệ.
        "https://target.com:99999/",         # Port ngoài miền cho phép.
        "https://target.com:abc/",           # Port không phải số.
        "https://sub..target.com/",          # Hostname có nhãn rỗng.
        "https://[:::1]/",                    # IPv6 sai định dạng.
    ])
    def test_ambiguous_blocked(self, sc, url):
        assert sc.is_in_scope(url) is False, url
        assert sc.explain(url)["in_scope"] is False


# ── MALFORMED: sai định dạng thì chặn ──

class TestMalformedFailClosed:
    @pytest.mark.parametrize("url", [
        "",
        None,
        "   ",
        "://broken",
        "https://",                          # Không có host.
        "/just/a/path",
        "ftp://target.com",                  # Scheme không được phép.
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://target.com\\@evil.com",     # Dùng backslash để khiến parser hiểu host khác nhau.
        "https://target.com\t.evil.com",     # Có ký tự tab.
        "https://target.com\n.evil.com",     # Có newline.
        "https:// target.com",               # Có khoảng trắng trong phần authority của URL.
        "https://exa mple.com",
        "https://tаrget.com",                # Chữ а Cyrillic nhìn giống a Latin.
        123,                                  # Đầu vào không phải chuỗi.
    ])
    def test_malformed_blocked(self, sc, url):
        assert sc.is_in_scope(url) is False, repr(url)


# ── Địa chỉ IP và dải CIDR ──

class TestIpCidr:
    @pytest.mark.parametrize("url,expected", [
        ("http://10.0.0.1/", True),
        ("https://10.0.0.254/", True),
        ("https://10.0.0.5/", False),        # IP bị loại bằng quy tắc /32.
        ("https://10.0.1.1/", False),        # Nằm ngoài dải /24.
        ("https://192.168.1.5/", True),      # Cho phép một IP cụ thể.
        ("https://192.168.1.6/", False),
        ("https://[2001:db8::1]/", True),    # Nằm trong dải CIDR IPv6.
        ("https://[2001:db8::1]:8080/", True),
        ("https://[2001:db9::1]/", False),   # Nằm ngoài dải CIDR IPv6.
        ("https://11.0.0.1/", False),
    ])
    def test_membership(self, sc_ip, url, expected):
        assert sc_ip.is_in_scope(url) is expected, url

    def test_domain_url_never_matches_ip_rule(self, sc_ip):
        assert sc_ip.is_in_scope("https://target.com") is False

    def test_ip_url_never_matches_domain_rule(self, sc):
        assert sc.is_in_scope("https://10.0.0.1") is False


# ── Thu hẹp phạm vi theo port và path ──

class TestPortPathNarrowing:
    def test_port_must_match(self, sc_portpath):
        assert sc_portpath.is_in_scope("https://api.example.com:8443/x") is True
        assert sc_portpath.is_in_scope("https://api.example.com/x") is False        # 443 khác 8443, không được coi là cùng port.
        assert sc_portpath.is_in_scope("https://api.example.com:9000/x") is False

    def test_path_prefix_with_boundary(self, sc_portpath):
        assert sc_portpath.is_in_scope("https://cdn.example.com/assets/app.js") is True
        assert sc_portpath.is_in_scope("https://cdn.example.com/assets") is True     # Chính đường dẫn thư mục đó.
        assert sc_portpath.is_in_scope("https://cdn.example.com/assetsxyz") is False # Kiểm tra ranh giới path.
        assert sc_portpath.is_in_scope("https://cdn.example.com/other") is False

    def test_narrowing_never_widens(self, sc_portpath):
        # Host không khớp quy tắc hostname nào vẫn phải bị chặn.
        assert sc_portpath.is_in_scope("https://www.example.com/assets/x") is False


# ── Chặn cấu hình wildcard vô tình mở rộng phạm vi ──

class TestWildcardWideningRejected:
    @pytest.mark.parametrize("pattern", [
        "*.com", "*.co.uk", "*.io", "*.net", "*.org",
        "*", "*.*", "*.internal", "https://*.com",
    ])
    def test_dangerous_wildcard_raises(self, pattern):
        with pytest.raises(ScopeError):
            ScopeChecker([pattern])

    @pytest.mark.parametrize("pattern", [
        "*.target.com", "target.com", "api.target.com", "*.internal.target.com",
    ])
    def test_safe_pattern_accepted(self, pattern):
        ScopeChecker([pattern])  # Không được phát sinh ngoại lệ ở ca hợp lệ.


# ── explain(): chỉ rõ quy tắc/lý do quyết định ──

class TestExplainAttribution:
    def test_allowed_names_rule(self, sc):
        v = sc.explain("https://sub.target.com")
        assert v["in_scope"] is True
        assert v["matched_rule"] == "*.target.com"
        assert v["kind"] == "domain"
        assert "sub.target.com" in v["reason"]

    def test_exclusion_names_rule(self, sc):
        v = sc.explain("https://blog.target.com")
        assert v["in_scope"] is False
        assert v["matched_rule"] == "blog.target.com"
        assert "exclusion" in v["reason"].lower()

    def test_out_of_scope_no_rule(self, sc):
        v = sc.explain("https://evil.com")
        assert v["in_scope"] is False
        assert v["matched_rule"] is None

    def test_invalid_kind(self, sc):
        v = sc.explain("https://target.com\\@evil.com")
        assert v["in_scope"] is False
        assert v["kind"] == "invalid"

    def test_ip_rule_named(self, sc_ip):
        v = sc_ip.explain("https://10.0.0.9")
        assert v["in_scope"] is True
        assert v["matched_rule"] == "10.0.0.0/24"
        assert v["kind"] == "ip"


# ── Tích hợp AutopilotGuard: chặn ở lớp thực thi dưới giao diện ──

class TestGuardIntegration:
    def _scoped(self, **kw):
        return AutopilotGuard(scope_checker=ScopeChecker(["target.com", "*.target.com"]), **kw)

    def test_in_scope_allowed(self):
        g = self._scoped()
        assert g.check_request("GET", "https://api.target.com/x")["decision"] == "allow"

    def test_lookalike_blocked_with_scope_reason(self):
        g = self._scoped()
        r = g.check_request("GET", "https://evil-target.com/")
        assert r["decision"] == "block"
        assert "scope" in r["reason"].lower()

    def test_backslash_trick_blocked(self):
        g = self._scoped()
        r = g.check_request("GET", "https://target.com\\@evil.com/")
        assert r["decision"] == "block"

    def test_block_result_carries_scope_rule_field(self):
        g = self._scoped()
        r = g.check_request("GET", "https://blog2.example.org/")
        assert r["decision"] == "block"
        assert "scope_rule" in r

    def test_scope_first_even_for_unsafe_method(self):
        g = self._scoped()
        r = g.check_request("DELETE", "https://evil.com/x")
        assert r["decision"] == "block"
        assert "scope" in r["reason"].lower()

    def test_fail_closed_with_no_scope(self):
        g = AutopilotGuard()  # fail_closed mặc định bằng True.
        assert g.check_request("GET", "https://anything.com/")["decision"] == "block"


# ── Thực thi phạm vi khi redirect trong HTTP client của repo ──

class TestRedirectScope:
    def test_redirect_to_out_of_scope_public_host_blocked(self):
        sc = ScopeChecker(["target.example", "*.target.example"])
        req = urllib.request.Request("https://target.example/start")
        with patch("tools.safe_http._one_hop") as hop:
            resp = MagicMock()
            resp.status = 302
            resp.headers = {"Location": "https://evil.com/pwn"}
            hop.return_value = resp
            with pytest.raises(urllib.error.URLError) as exc:
                safe_urlopen(req, scope_checker=sc)
            assert "scope" in str(exc.value).lower()

    def test_redirect_to_in_scope_host_followed(self):
        sc = ScopeChecker(["target.example", "*.target.example"])
        req = urllib.request.Request("https://target.example/start")
        final = MagicMock()
        final.status = 200
        with patch("tools.safe_http._one_hop") as hop:
            redirect = MagicMock()
            redirect.status = 302
            redirect.headers = {"Location": "https://api.target.example/final"}
            hop.side_effect = [redirect, final]
            assert safe_urlopen(req, scope_checker=sc) is final

    def test_no_scope_checker_preserves_old_behavior(self):
        req = urllib.request.Request("https://target.example/start")
        final = MagicMock()
        final.status = 200
        with patch("tools.safe_http._one_hop") as hop:
            redirect = MagicMock()
            redirect.status = 302
            redirect.headers = {"Location": "https://somewhere-else.com/final"}
            hop.side_effect = [redirect, final]
            # Không có scope_checker thì chỉ áp lớp chống SSRF; host public được theo redirect.
            assert safe_urlopen(req) is final


# ── Dùng thống nhất bộ phân tích host ──

class TestUnifiedHostParser:
    @pytest.mark.parametrize("url,expected", [
        ("https://target.com:8443/x", "target.com:8443"),
        ("https://target.com/x", "target.com"),
        ("https://API.TARGET.COM", "api.target.com"),
        ("https://[2001:db8::1]:80/x", "2001:db8::1:80"),
        ("garbage \\ bad", ""),
        ("", ""),
    ])
    def test_extract_host_port(self, url, expected):
        assert extract_host_port(url) == expected

    def test_guard_uses_same_parser(self):
        assert AutopilotGuard._extract_host("https://target.com:8443/x") == "target.com:8443"
        # Thủ thuật backslash không được tạo host hợp lệ; chặn ngay ở bước parse.
        assert AutopilotGuard._extract_host("https://target.com\\@evil.com") == ""
