"""Kiểm tra AutopilotGuard: lớp kiểm tra chung trước mỗi request trong chế độ autopilot."""

import time
import pytest

from memory.audit_log import (
    AutopilotGuard,
    CircuitBreaker,
    RateLimiter,
    SafeMethodPolicy,
)


class TestAutopilotGuardAllow:
    """Cho phép request dùng phương thức an toàn tới host chưa bị cơ chế ngắt chặn."""

    def test_safe_get_on_healthy_host(self):
        guard = AutopilotGuard(fail_closed=False)
        result = guard.check_request("GET", "https://target.com/api/users")
        assert result["decision"] == "allow"

    def test_safe_head_allowed(self):
        guard = AutopilotGuard(fail_closed=False)
        result = guard.check_request("HEAD", "https://target.com/")
        assert result["decision"] == "allow"

    def test_safe_options_allowed(self):
        guard = AutopilotGuard(fail_closed=False)
        result = guard.check_request("OPTIONS", "https://target.com/api")
        assert result["decision"] == "allow"


class TestAutopilotGuardUnsafeMethods:
    """Phương thức có thể đổi trạng thái phải yêu cầu chấp thuận."""

    def test_post_requires_approval(self):
        guard = AutopilotGuard(fail_closed=False)
        result = guard.check_request("POST", "https://target.com/api/users")
        assert result["decision"] == "require_approval"
        assert "unsafe method" in result["reason"].lower() or "method" in result["reason"].lower()

    def test_put_requires_approval(self):
        guard = AutopilotGuard(fail_closed=False)
        result = guard.check_request("PUT", "https://target.com/api/users/1")
        assert result["decision"] == "require_approval"

    def test_delete_requires_approval(self):
        guard = AutopilotGuard(fail_closed=False)
        result = guard.check_request("DELETE", "https://target.com/api/users/1")
        assert result["decision"] == "require_approval"

    def test_patch_requires_approval(self):
        guard = AutopilotGuard(fail_closed=False)
        result = guard.check_request("PATCH", "https://target.com/api/users/1")
        assert result["decision"] == "require_approval"


class TestAutopilotGuardCircuitBreaker:
    """Phải chặn request tới host đã kích hoạt circuit breaker."""

    def test_block_when_circuit_tripped(self):
        guard = AutopilotGuard(circuit_threshold=2, fail_closed=False)
        # Gây đủ lỗi để kích hoạt cơ chế tạm chặn.
        guard.record_failure("target.com")
        guard.record_failure("target.com")
        result = guard.check_request("GET", "https://target.com/api")
        assert result["decision"] == "block"
        assert "circuit" in result["reason"].lower() or "tripped" in result["reason"].lower()

    def test_allow_after_cooldown(self):
        guard = AutopilotGuard(circuit_threshold=2, circuit_cooldown=0.1, fail_closed=False)
        guard.record_failure("target.com")
        guard.record_failure("target.com")
        assert guard.check_request("GET", "https://target.com/api")["decision"] == "block"
        time.sleep(0.15)
        assert guard.check_request("GET", "https://target.com/api")["decision"] == "allow"

    def test_success_resets_breaker(self):
        guard = AutopilotGuard(circuit_threshold=3, fail_closed=False)
        guard.record_failure("target.com")
        guard.record_failure("target.com")
        guard.record_success("target.com")
        guard.record_failure("target.com")
        # Sau reset chỉ có một lần lỗi, chưa đạt ngưỡng chặn.
        result = guard.check_request("GET", "https://target.com/api")
        assert result["decision"] == "allow"

    def test_different_hosts_independent(self):
        guard = AutopilotGuard(circuit_threshold=2, fail_closed=False)
        guard.record_failure("bad.com")
        guard.record_failure("bad.com")
        # bad.com đã bị chặn, còn good.com vẫn được phép.
        assert guard.check_request("GET", "https://bad.com/api")["decision"] == "block"
        assert guard.check_request("GET", "https://good.com/api")["decision"] == "allow"


class TestAutopilotGuardHostExtraction:
    """Guard phải tách host từ URL để kiểm tra circuit breaker đúng host."""

    def test_extracts_host_from_https(self):
        guard = AutopilotGuard(circuit_threshold=2, fail_closed=False)
        guard.record_failure("target.com")
        guard.record_failure("target.com")
        result = guard.check_request("GET", "https://target.com/api/users")
        assert result["decision"] == "block"

    def test_extracts_host_with_port(self):
        guard = AutopilotGuard(circuit_threshold=2, fail_closed=False)
        guard.record_failure("target.com:8080")
        guard.record_failure("target.com:8080")
        result = guard.check_request("GET", "https://target.com:8080/api")
        assert result["decision"] == "block"


class TestAutopilotGuardCombined:
    """Các cổng phối hợp đúng: kiểm tra circuit breaker trước chính sách phương thức."""

    def test_circuit_breaker_takes_precedence(self):
        """Host đã bị tạm chặn thì vẫn chặn dù phương thức được xem là an toàn."""
        guard = AutopilotGuard(circuit_threshold=2, fail_closed=False)
        guard.record_failure("target.com")
        guard.record_failure("target.com")
        result = guard.check_request("GET", "https://target.com/api")
        assert result["decision"] == "block"

    def test_unsafe_method_on_healthy_host(self):
        """Host bình thường và phương thức không an toàn: yêu cầu chấp thuận, chưa phải chặn hẳn."""
        guard = AutopilotGuard(fail_closed=False)
        result = guard.check_request("DELETE", "https://target.com/api/users/1")
        assert result["decision"] == "require_approval"

    def test_unsafe_method_on_tripped_host(self):
        """Host đã bị tạm chặn và phương thức không an toàn: chặn, vì circuit breaker được ưu tiên."""
        guard = AutopilotGuard(circuit_threshold=2, fail_closed=False)
        guard.record_failure("target.com")
        guard.record_failure("target.com")
        result = guard.check_request("DELETE", "https://target.com/api")
        assert result["decision"] == "block"


class TestAutopilotGuardStatus:
    """Lấy trạng thái guard của một host."""

    def test_status_healthy(self):
        guard = AutopilotGuard(fail_closed=False)
        status = guard.get_host_status("target.com")
        assert status["circuit_tripped"] is False
        assert status["failures"] == 0

    def test_status_after_failures(self):
        guard = AutopilotGuard(circuit_threshold=5, fail_closed=False)
        guard.record_failure("target.com")
        guard.record_failure("target.com")
        status = guard.get_host_status("target.com")
        assert status["failures"] == 2
        assert status["circuit_tripped"] is False

    def test_status_tripped(self):
        guard = AutopilotGuard(circuit_threshold=2, fail_closed=False)
        guard.record_failure("target.com")
        guard.record_failure("target.com")
        status = guard.get_host_status("target.com")
        assert status["circuit_tripped"] is True


class TestAutopilotGuardDisabledPolicy:
    """Khi tắt safe_methods_only, mọi method đều qua bước kiểm tra phương thức."""

    def test_disabled_allows_delete(self):
        guard = AutopilotGuard(safe_methods_only=False, fail_closed=False)
        result = guard.check_request("DELETE", "https://target.com/api/users/1")
        assert result["decision"] == "allow"


# ---------------------------------------------------------------------------
# Thực thi phạm vi: nối ScopeChecker vào guard của autopilot để request
# ngoài phạm vi bị chặn hẳn; thiếu cấu hình phạm vi cũng mặc định chặn.
# ---------------------------------------------------------------------------

from tools.scope_checker import ScopeChecker


def _scoped(**kwargs):
    """Tạo AutopilotGuard cho *.target.com để thử các quy tắc phạm vi."""
    checker = ScopeChecker(domains=["target.com", "*.target.com"])
    return AutopilotGuard(scope_checker=checker, **kwargs)


class TestAutopilotGuardScope:
    """ScopeChecker biến vi phạm phạm vi thành quyết định chặn tự động."""

    def test_in_scope_host_allowed(self):
        guard = _scoped()
        result = guard.check_request("GET", "https://api.target.com/users")
        assert result["decision"] == "allow"

    def test_out_of_scope_host_blocked(self):
        guard = _scoped()
        result = guard.check_request("GET", "https://evil.com/users")
        assert result["decision"] == "block"
        assert "scope" in result["reason"].lower()

    def test_lookalike_domain_blocked(self):
        """evil-target.com không được khớp với *.target.com."""
        guard = _scoped()
        result = guard.check_request("GET", "https://evil-target.com/")
        assert result["decision"] == "block"
        assert "scope" in result["reason"].lower()

    def test_scope_checked_before_method_policy(self):
        """Method ngoài phạm vi phải bị chặn, không chỉ đưa vào chờ duyệt."""
        guard = _scoped()
        result = guard.check_request("DELETE", "https://evil.com/api")
        assert result["decision"] == "block"
        assert "scope" in result["reason"].lower()

    def test_scope_checked_before_circuit_breaker(self):
        """Phạm vi được xét trước: host ngoài phạm vi phải bị chặn với lý do phạm vi, dù bản thân host chưa bị circuit breaker chặn."""
        guard = _scoped(circuit_threshold=2)
        result = guard.check_request("GET", "https://evil.com/api")
        assert result["decision"] == "block"
        assert "scope" in result["reason"].lower()

    def test_in_scope_unsafe_method_still_needs_approval(self):
        """Nằm trong phạm vi không có nghĩa được bỏ qua chính sách phương thức."""
        guard = _scoped()
        result = guard.check_request("POST", "https://api.target.com/users")
        assert result["decision"] == "require_approval"


class TestAutopilotGuardFailClosed:
    """Chưa cấu hình phạm vi thì mặc định chặn mọi request."""

    def test_no_scope_blocks_by_default(self):
        guard = AutopilotGuard()  # fail_closed mặc định bằng True.
        result = guard.check_request("GET", "https://anything.com/")
        assert result["decision"] == "block"
        assert "no scope" in result["reason"].lower()

    def test_fail_open_opt_out_allows(self):
        """Chỉ khi truyền rõ fail_closed=False mới khôi phục hành vi cho phép như trước."""
        guard = AutopilotGuard(fail_closed=False)
        result = guard.check_request("GET", "https://anything.com/")
        assert result["decision"] == "allow"
