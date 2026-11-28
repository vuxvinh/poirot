"""Kiểm thử đường thực thi ở Phase 2: kiểm tra nửa sau của điều kiện bảo vệ phạm vi.

Quyết định deny không có ích nếu một nhánh khác vẫn gửi request. Với mỗi điểm có thể chạy scanner — CLI trực tiếp trong tools/hunt.py và adapter MCP — test phải chứng minh mục tiêu ngoài phạm vi không chỉ bị gắn nhãn mà còn không khởi chạy tiến trình con nào. Host ngoài phạm vi thu được từ recon cũng phải bị lọc trước khi scanner đọc.

Đường agent/dispatch được kiểm tra ở test_agent_dispatcher_scope.py bằng việc khẳng định công cụ thật không chạy; file này tập trung CLI và MCP.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MCP = ROOT / "poirot" / "mcp" / "poirot-mcp"
for p in (str(MCP), str(ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

import tools.hunt as hunt
from tools.scope_checker import ScopeChecker


class _ExplodingPopen:
    """Thay subprocess.Popen bằng lớp sẽ làm test thất bại ngay khi được tạo, nhờ đó chứng minh target bị chặn chưa bao giờ tới bước sinh tiến trình."""

    def __init__(self, *a, **k):  # noqa: D401
        raise AssertionError(f"subprocess spawned for a blocked target: {a!r}")


class _FakeProc:
    def __init__(self, rc=0):
        self.returncode = rc

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        pass


@pytest.fixture(autouse=True)
def _reset_scope():
    """Không để cấu hình scope CLI dùng chung ở cấp tiến trình rò sang test khác."""
    hunt.set_scope_checker(None)
    yield
    hunt.set_scope_checker(None)


# ── CLI tools/hunt.py: mục tiêu ngoài phạm vi không được khởi chạy scanner ──

class TestHuntCliNonExecution:
    @pytest.mark.parametrize("fn", [
        "run_recon", "run_vuln_scan", "run_graphql_audit",
        "run_cve_hunt", "run_zero_day_fuzzer",
    ])
    def test_out_of_scope_target_blocks_before_spawn(self, fn, monkeypatch):
        monkeypatch.setattr(hunt.subprocess, "Popen", _ExplodingPopen)
        hunt.set_scope_checker(ScopeChecker(["example.com", "*.example.com"]))
        result = getattr(hunt, fn)("evil.com")
        assert result is False  # Đã từ chối.
        # Nếu tới bước tạo tiến trình thì _ExplodingPopen đã ném lỗi; chạy tới đây chứng minh
        # không có tiến trình con nào được khởi chạy.

    def test_lookalike_target_blocked(self, monkeypatch):
        monkeypatch.setattr(hunt.subprocess, "Popen", _ExplodingPopen)
        hunt.set_scope_checker(ScopeChecker(["*.example.com"]))
        assert hunt.run_recon("evil-example.com") is False

    def test_in_scope_target_proceeds(self, monkeypatch):
        """Mục tiêu được phép vẫn phải chạy, tránh chặn quá mức."""
        spawned = {}

        def _fake_popen(cmd, *a, **k):
            spawned["cmd"] = cmd
            return _FakeProc(0)

        monkeypatch.setattr(hunt.subprocess, "Popen", _fake_popen)
        monkeypatch.setattr(hunt, "_filter_recon_scope", lambda d: None)
        hunt.set_scope_checker(ScopeChecker(["example.com", "*.example.com"]))
        assert hunt.run_recon("example.com") is True
        assert "example.com" in spawned["cmd"]

    def test_no_scope_does_not_block_legacy_cli(self, monkeypatch):
        """Khi không truyền --scope-domain, CLI cũ vẫn chạy theo lựa chọn tường minh của người vận hành; main() phải phát cảnh báo rõ về hành vi fail-open này."""
        monkeypatch.setattr(hunt.subprocess, "Popen", lambda *a, **k: _FakeProc(0))
        hunt.set_scope_checker(None)
        assert hunt.run_recon("evil.com") is True

    def test_cidr_target_with_domain_only_scope_blocked(self, monkeypatch):
        """Scope chỉ có domain không được tự cho phép quét cả CIDR; thiếu quyền phải chặn."""
        monkeypatch.setattr(hunt.subprocess, "Popen", _ExplodingPopen)
        hunt.set_scope_checker(ScopeChecker(["example.com", "*.example.com"]))
        assert hunt.run_recon("10.0.0.0/24") is False

    def test_cidr_target_with_matching_ip_scope_allowed(self, monkeypatch):
        """CIDR được quy tắc IP/CIDR bao phủ đầy đủ thì được tiếp tục."""
        monkeypatch.setattr(hunt.subprocess, "Popen", lambda *a, **k: _FakeProc(0))
        monkeypatch.setattr(hunt, "_filter_recon_scope", lambda d: None)
        hunt.set_scope_checker(ScopeChecker(["10.0.0.0/16"]))
        assert hunt.run_recon("10.0.0.0/24") is True

    def test_list_target_with_out_of_scope_entry_blocked(self, tmp_path, monkeypatch):
        monkeypatch.setattr(hunt.subprocess, "Popen", _ExplodingPopen)
        listing = tmp_path / "hosts.txt"
        listing.write_text("api.example.com\nevil.com\n")
        hunt.set_scope_checker(ScopeChecker(["example.com", "*.example.com"]))
        assert hunt.run_recon(str(listing)) is False


# ── Giữ redirect trong phạm vi: recon không được theo sang host ngoài scope ──

class TestReconRedirectScopeEnv:
    """Khi bật scope, run_recon phải truyền SCOPE_ENFORCED=1 để recon_engine.sh tắt follow redirect của httpx. Như vậy host được phép không thể dùng 302 dẫn probe sang host ngoài phạm vi. Đường desktop agent cũng dùng checker chung trong module hunt qua run_agent_hunt."""

    def _capture_run_recon(self, monkeypatch, checker):
        spawned = {}

        def _fake_popen(cmd, *a, **k):
            spawned["cmd"] = cmd
            spawned["env"] = k.get("env") or {}
            return _FakeProc(0)

        monkeypatch.setattr(hunt.subprocess, "Popen", _fake_popen)
        monkeypatch.setattr(hunt, "_filter_recon_scope", lambda d: None)
        hunt.set_scope_checker(checker)
        assert hunt.run_recon("example.com") is True
        return spawned

    def test_scope_enforced_flag_exported_when_scoped(self, monkeypatch):
        spawned = self._capture_run_recon(
            monkeypatch, ScopeChecker(["example.com", "*.example.com"]))
        assert spawned["env"].get("SCOPE_ENFORCED") == "1"

    def test_no_scope_enforced_flag_when_unscoped(self, monkeypatch):
        spawned = self._capture_run_recon(monkeypatch, None)
        assert "SCOPE_ENFORCED" not in spawned["env"]

    def test_recon_engine_drops_follow_redirects_under_enforcement(self):
        """Bản thân recon_engine.sh phải bỏ -follow-redirects khi SCOPE_ENFORCED=1; kiểm tra tĩnh ngay trên mã Bash."""
        src = (ROOT / "poirot" / "tools" / "recon_engine.sh").read_text()
        assert 'SCOPE_ENFORCED:-0' in src
        assert "HTTPX_REDIRECT_ARGS=()" in src


# ── CLI tools/hunt.py: lọc URL từ recon theo phạm vi ──

class TestHuntReconFiltering:
    def test_filter_recon_scope_drops_out_of_scope(self, tmp_path, monkeypatch):
        recon = tmp_path / "recon" / "example.com"
        (recon / "urls").mkdir(parents=True)
        (recon / "live").mkdir(parents=True)
        allf = recon / "urls" / "all.txt"
        allf.write_text(
            "https://api.example.com/a\n"
            "https://evil.com/x\n"
            "https://sub.example.com/b\n"
            "https://evil-example.com/y\n"
        )
        live = recon / "live" / "urls.txt"
        live.write_text("https://cdn.example.com/z\nhttps://attacker.net/p\n")

        monkeypatch.setattr(hunt, "RECON_DIR", str(tmp_path / "recon"))
        hunt.set_scope_checker(ScopeChecker(["example.com", "*.example.com"]))
        hunt._filter_recon_scope("example.com")

        kept_all = allf.read_text().split()
        assert kept_all == ["https://api.example.com/a", "https://sub.example.com/b"]
        kept_live = live.read_text().split()
        assert kept_live == ["https://cdn.example.com/z"]

    def test_filter_noop_without_scope(self, tmp_path, monkeypatch):
        recon = tmp_path / "recon" / "example.com" / "urls"
        recon.mkdir(parents=True)
        allf = recon / "all.txt"
        allf.write_text("https://evil.com/x\n")
        monkeypatch.setattr(hunt, "RECON_DIR", str(tmp_path / "recon"))
        hunt.set_scope_checker(None)
        hunt._filter_recon_scope("example.com")
        assert allf.read_text() == "https://evil.com/x\n"  # Không bị thay đổi.


# ── Adapter MCP: từ chối hunt ngoài phạm vi trước khi chạy scanner ──

class TestMcpAdapterEnforcement:
    def test_run_hunt_out_of_scope_denied_no_spawn(self, monkeypatch):
        import adapters

        # Nếu gọi tới hunt_target hoặc vuln_scanner.sh thì chúng sẽ cố chạy;
        # cho cả hai ném lỗi để chứng minh không đường nào được gọi.
        import tools.hunt as hunt_mod
        monkeypatch.setattr(hunt_mod, "hunt_target",
                            lambda *a, **k: (_ for _ in ()).throw(AssertionError("hunt_target ran")))
        monkeypatch.setattr(adapters.subprocess, "run",
                            lambda *a, **k: (_ for _ in ()).throw(AssertionError("scanner ran")))
        checker = ScopeChecker(["example.com", "*.example.com"])
        out = adapters.run_hunt("evil.com", scope_checker=checker)
        assert out["status"] == "denied"
        assert out["error"] == "OUT_OF_SCOPE"

    def test_run_hunt_installs_scope_around_hunt_target(self, monkeypatch):
        """Trong thời gian hunt_target chạy với mục tiêu hợp lệ, MCP phải gắn checker dùng chung vào hunt.py để cả lượt recon/quét được chạy lại vẫn theo scope, rồi khôi phục checker cũ. Nhờ vậy không còn lỗ hổng lọc một lần nhưng sau đó recon bổ sung URL ngoài phạm vi."""
        import adapters
        import tools.hunt as hunt_mod

        seen = {}

        def _fake_hunt_target(target, *a, **k):
            seen["during"] = hunt_mod._SCOPE_CHECKER
            return {"ok": True}

        monkeypatch.setattr(hunt_mod, "hunt_target", _fake_hunt_target)
        hunt_mod.set_scope_checker(None)
        checker = ScopeChecker(["example.com", "*.example.com"])
        adapters.run_hunt("example.com", scope_checker=checker)
        assert seen["during"] is checker          # Checker đã được gắn trong lúc hunt_target chạy.
        assert hunt_mod._SCOPE_CHECKER is None     # Đã khôi phục sau khi xong.

    def test_run_recon_filters_discovered_urls(self, tmp_path, monkeypatch):
        import adapters

        target = "example.com"
        recon = tmp_path / "recon" / target
        (recon / "urls").mkdir(parents=True)
        allf = recon / "urls" / "all.txt"
        allf.write_text("https://api.example.com/a\nhttps://evil.com/x\n")

        monkeypatch.setattr(adapters, "REPO", tmp_path)
        # Giả lập recon_engine.sh chạy thành công nhưng không tạo thêm dữ liệu.
        monkeypatch.setattr(adapters.subprocess, "run",
                            lambda *a, **k: type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})())
        # Tránh bước ingest lead chạm vào memory thật.
        monkeypatch.setattr(adapters, "_sys_path", lambda: None)
        import types
        fake_lb = types.SimpleNamespace(ingest=lambda *a, **k: None)
        monkeypatch.setitem(sys.modules, "tools.lead_board", fake_lb)

        checker = ScopeChecker(["example.com", "*.example.com"])
        # REPO tạm thiếu recon_engine.sh sẽ khiến adapter trả sớm, nên tạo file giả này.
        (tmp_path / "tools").mkdir(parents=True, exist_ok=True)
        (tmp_path / "tools" / "recon_engine.sh").write_text("#!/bin/bash\n")

        out = adapters.run_recon(target, scope_checker=checker)
        assert allf.read_text().split() == ["https://api.example.com/a"]
        assert out.get("scope_filtered_out_of_scope", {}).get("urls/all.txt") == 1


# ── authorize_url của chính sách MCP: khôi phục yêu cầu duyệt method ──

class TestMcpAuthorizeUrl:
    def _engine(self):
        from policy import PolicyEngine
        return PolicyEngine(domains=["example.com", "*.example.com"])

    def test_get_in_scope_allow(self):
        from policy.decisions import DecisionKind
        assert self._engine().authorize_url("GET", "https://api.example.com/x").kind == DecisionKind.ALLOW

    def test_get_out_of_scope_block(self):
        from policy.decisions import DecisionKind
        assert self._engine().authorize_url("GET", "https://evil.com/x").kind == DecisionKind.BLOCK

    def test_unsafe_method_in_scope_requires_approval(self):
        """Lỗi cũ so dict với chuỗi, khiến POST âm thầm được ALLOW. Bản sửa phải trả REQUIRE_APPROVAL cho phương thức làm đổi trạng thái."""
        from policy.decisions import DecisionKind
        assert self._engine().authorize_url("POST", "https://api.example.com/x").kind == DecisionKind.REQUIRE_APPROVAL

    def test_no_scope_blocks(self):
        from policy import PolicyEngine
        from policy.decisions import DecisionKind
        assert PolicyEngine().authorize_url("GET", "https://anything.com/").kind == DecisionKind.BLOCK
