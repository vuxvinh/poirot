"""save_config() trong engine.py phải ghi ~/.poirot/config.json với quyền 0600, tức chỉ chủ file được đọc/ghi trên hệ hỗ trợ quyền Unix, vì file chứa API key provider ở dạng rõ. Xem finding #12, SECURITY-REVIEW-2026-08-22.md."""
import os
import stat
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import engine


class TestConfigFilePermissions:
    def test_saved_config_is_owner_only_readable(self, tmp_path, monkeypatch):
        fake_config = tmp_path / "config.json"
        monkeypatch.setattr(engine, "CONFIG", fake_config)
        engine.save_config({"ANTHROPIC_API_KEY": "sk-test"})
        mode = stat.S_IMODE(os.stat(fake_config).st_mode)
        assert mode == 0o600
