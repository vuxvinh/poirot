"""Không file nào trong nhóm này được tạo SSL context với CERT_NONE hoặc check_hostname=False chỉ vì không import được certifi. Theo bản nguồn, certifi chưa phải dependency khai báo nên đó có thể là trạng thái cài đặt mặc định; tắt xác minh như vậy khiến request chứa credential trong công cụ OAuth spray/IDOR dễ bị trung gian giả mạo máy chủ. Xem finding #9 (MEDIUM), SECURITY-REVIEW-2026-08-22.md."""
import ast
import os

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

FILES = [
    "poirot/tools/_spray_oauth.py",
    "poirot/tools/h1_mutation_idor.py",
    "poirot/tools/learn.py",
    "poirot/tools/validate.py",
    "poirot/tools/waf_response_analyzer.py",
    "poirot/mcp/hackerone-mcp/server.py",
]


class TestNoCertNoneFallback:
    def test_no_file_sets_cert_none(self):
        offenders = []
        for rel_path in FILES:
            path = os.path.join(REPO_ROOT, rel_path)
            with open(path) as f:
                source = f.read()
            if "CERT_NONE" in source:
                offenders.append(rel_path)
        assert not offenders, f"CERT_NONE still present in: {offenders}"

    def test_no_file_sets_check_hostname_false(self):
        offenders = []
        for rel_path in FILES:
            path = os.path.join(REPO_ROOT, rel_path)
            with open(path) as f:
                source = f.read()
            if "check_hostname = False" in source or "check_hostname=False" in source:
                offenders.append(rel_path)
        assert not offenders, f"check_hostname disabled in: {offenders}"
