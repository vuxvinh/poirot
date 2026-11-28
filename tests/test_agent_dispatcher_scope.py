"""Kiểm tra cổng phạm vi của ToolDispatcher trên chính đường chạy autopilot, nơi trước đây chưa nối AutopilotGuard vào.

Trước bản sửa, ToolDispatcher.dispatch() trong agent.py gọi thẳng các hàm run_* của hunt.py mà không kiểm tra phạm vi, circuit breaker hay chính sách HTTP method, kể cả khi run_agent_hunt() đã nhận scope_checker. Các test này kiểm tra đường dispatch thực tế; phần kiểm tra riêng AutopilotGuard nằm ở test_autopilot_guard.py.
"""

import pytest

import agent
from agent import HuntMemory, ToolDispatcher
from tools.scope_checker import ScopeChecker


@pytest.fixture
def memory(tmp_path):
    return HuntMemory(str(tmp_path / "agent_session.json"))


@pytest.fixture
def fake_hunt(monkeypatch):
    """Thay agent._h() bằng bản giả để công cụ mạng không chạy lệnh thật."""

    class FakeHunt:
        def __init__(self):
            self.calls = []

        def run_recon(self, domain, **kwargs):
            self.calls.append(("run_recon", domain, kwargs))
            return True

        def run_vuln_scan(self, domain, **kwargs):
            self.calls.append(("run_vuln_scan", domain, kwargs))
            return True

        def _resolve_recon_dir(self, domain):
            return str(domain)

    fake = FakeHunt()
    monkeypatch.setattr(agent, "_h", lambda: fake)
    return fake


class TestNoScopeConfigured:
    """AutopilotGuard mặc định fail_closed=True: dispatch() phải kế thừa cách chặn khi thiếu dữ liệu phạm vi, kể cả khi bên gọi không truyền scope_checker."""

    def test_network_tool_blocked_with_no_scope_checker(self, memory, fake_hunt):
        dispatcher = ToolDispatcher("target.com", memory)
        result = dispatcher.dispatch("run_recon", {})
        assert result.startswith("BLOCKED by scope guard:")
        assert "no scope" in result.lower()
        assert fake_hunt.calls == []  # Công cụ thật tuyệt đối không được chạy.

    def test_local_tools_unaffected_by_missing_scope(self, memory, fake_hunt):
        dispatcher = ToolDispatcher("target.com", memory)
        result = dispatcher.dispatch("update_working_memory", {"notes": "hi"})
        assert "Working memory updated" in result
        result = dispatcher.dispatch("finish", {"verdict": "done"})
        assert result.startswith("FINISH:")


class TestScopeConfigured:
    def test_in_scope_domain_allowed_through(self, memory, fake_hunt):
        checker = ScopeChecker(domains=["target.com", "*.target.com"])
        dispatcher = ToolDispatcher("target.com", memory, scope_checker=checker)
        result = dispatcher.dispatch("run_recon", {})
        assert not result.startswith("BLOCKED")
        assert fake_hunt.calls and fake_hunt.calls[0][0] == "run_recon"

    def test_out_of_scope_domain_blocked(self, memory, fake_hunt):
        """Dispatcher được tạo cho domain không nằm trong danh sách cho phép của chương trình, chẳng hạn gõ nhầm --target so với --domain."""
        checker = ScopeChecker(domains=["other-program.com"])
        dispatcher = ToolDispatcher("target.com", memory, scope_checker=checker)
        result = dispatcher.dispatch("run_vuln_scan", {})
        assert result.startswith("BLOCKED by scope guard:")
        assert "scope" in result.lower()
        assert fake_hunt.calls == []

    def test_lookalike_domain_blocked(self, memory, fake_hunt):
        checker = ScopeChecker(domains=["*.target.com"])
        dispatcher = ToolDispatcher("evil-target.com", memory, scope_checker=checker)
        result = dispatcher.dispatch("run_recon", {})
        assert result.startswith("BLOCKED by scope guard:")
        assert fake_hunt.calls == []
