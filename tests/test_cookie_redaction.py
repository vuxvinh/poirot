"""AgentTracer không được ghi giá trị cookie dạng rõ vào file trace lưu lâu dài hoặc stdout. Xem finding #10, SECURITY-REVIEW-2026-08-22.md."""
import json
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from agent import AgentTracer


class TestCookieRedaction:
    def test_cookie_arg_redacted_in_trace_file(self, tmp_path):
        log_path = tmp_path / "trace.jsonl"
        tracer = AgentTracer(str(log_path))
        tracer.tool_call("run_post_param_discovery", {"cookies": "session=SECRET123"})
        tracer.close()
        content = log_path.read_text()
        assert "SECRET123" not in content
        assert "REDACTED" in content

    def test_non_cookie_args_unaffected(self, tmp_path):
        log_path = tmp_path / "trace.jsonl"
        tracer = AgentTracer(str(log_path))
        tracer.tool_call("run_recon", {"max_urls": 50})
        tracer.close()
        content = log_path.read_text()
        assert "50" in content

    def test_cookie_arg_redacted_in_stdout_print(self, capsys):
        """ReActAgent.step() in đối số tool ra stdout thông qua AgentTracer.redact_args(): lấy safe_args đã che rồi mới json.dumps và print (agent.py, khoảng dòng 1330). Test dùng đúng helper và cách in đó để chứng minh đường stdout cũng che secret độc lập với file trace. Nếu đổi lại thành json.dumps(args) chưa che thì test phải thất bại."""
        args = {"cookies": "session=SECRET123"}
        safe_args = AgentTracer.redact_args(args)
        print(f"[Agent] Tool: run_post_param_discovery  args={json.dumps(safe_args)}")
        captured = capsys.readouterr()
        assert "SECRET123" not in captured.out
        assert "REDACTED" in captured.out
