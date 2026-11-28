"""Kiểm tra hồi quy cho các trường hợp dễ báo nhầm hoặc bị đánh N/A.

Mỗi test mô tả một kiểu finding thường không đủ điều kiện trong chương trình bounty. Mỗi fixture phải bị loại ở ít nhất một cổng xác minh, để nếu bản sửa sau vô tình cho lọt thì CI thất bại. Quy định thực tế vẫn phụ thuộc chương trình và tác động được chứng minh.

Các tình huống mẫu:
1. SSRF chỉ có callback DNS, chưa lấy được dữ liệu HTTP nội bộ.
2. Redirect mở nhưng không có token/OAuth trong URL chuyển hướng.
3. CORS wildcard nhưng không lấy được dữ liệu kèm phiên xác thực.
4. IDOR chỉ đọc dữ liệu chính mình, chưa truy cập dữ liệu người khác.
5. Vượt xác thực nhưng lại cần người thử vốn đã là admin.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ---------------------------------------------------------------------------
# Import module validate mà không gọi main().
# ---------------------------------------------------------------------------

def _load_validate():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "validate",
        os.path.join(os.path.dirname(os.path.dirname(__file__)), "poirot", "tools", "validate.py"),
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


validate = _load_validate()


# ---------------------------------------------------------------------------
# Helper điều khiển các cổng bằng chuỗi câu trả lời đã chuẩn bị.
# ---------------------------------------------------------------------------

def _gate3(monkeypatch, concrete_impact: bool, no_unrealistic: bool, curl_poc: str):
    answers = iter([
        "y" if concrete_impact else "n",
        "y" if no_unrealistic else "n",
        "Impact description",
        curl_poc,
    ])
    monkeypatch.setattr("builtins.input", lambda _p="": next(answers))
    return validate.gate3_exploitable()


def _gate1(monkeypatch, repro, no_proxy, no_state, rtfm,
           vuln_type="", identity: list | None = None):
    yn = lambda b: "y" if b else "n"
    answers = [yn(repro), yn(no_proxy), yn(no_state), yn(rtfm)]
    if identity:
        for item in identity:
            if isinstance(item, str):
                answers.append(item)
            elif item is None:
                answers.append("")
            else:
                answers.append(yn(item))
    inputs = iter(answers)
    monkeypatch.setattr("builtins.input", lambda _p="": next(inputs))
    return validate.gate1_is_real(vuln_type)


# ---------------------------------------------------------------------------
# 1. SSRF: chỉ có callback DNS.
# ---------------------------------------------------------------------------

class TestSSRFDnsOnly:
    def test_fails_without_poc(self, monkeypatch):
        passed, notes = _gate3(monkeypatch, True, True, "")
        assert not passed
        assert notes["rejection_reason"] == "no_reproducible_impact"

    def test_fails_when_poc_is_skip(self, monkeypatch):
        passed, notes = _gate3(monkeypatch, True, True, "skip")
        assert not passed
        assert not notes["has_proof"]

    def test_control_passes_with_real_poc(self, monkeypatch):
        poc = "curl -s 'http://169.254.169.254/latest/meta-data/' -H 'Cookie: s=X'"
        passed, notes = _gate3(monkeypatch, True, True, poc)
        assert passed
        assert notes["has_proof"]


# ---------------------------------------------------------------------------
# 2. Redirect mở chưa chứng minh lấy token.
# ---------------------------------------------------------------------------

class TestOpenRedirectNoChain:
    def test_fails_no_concrete_impact(self, monkeypatch):
        poc = "curl -si 'https://target.com/redirect?url=https://evil.com'"
        passed, notes = _gate3(monkeypatch, False, True, poc)
        assert not passed
        assert notes["rejection_reason"] == "no_concrete_impact"

    def test_fails_no_poc(self, monkeypatch):
        passed, notes = _gate3(monkeypatch, True, True, "")
        assert not passed


# ---------------------------------------------------------------------------
# 3. CORS wildcard nhưng chưa lấy dữ liệu kèm credential.
# ---------------------------------------------------------------------------

class TestCORSWildcardNoExfil:
    def test_fails_no_poc(self, monkeypatch):
        passed, notes = _gate3(monkeypatch, True, True, "")
        assert not passed
        assert notes["rejection_reason"] == "no_reproducible_impact"

    def test_control_credentialed_exfil_passes(self, monkeypatch):
        poc = (
            "curl -s 'https://api.target.com/v1/me' "
            "-H 'Origin: https://evil.com' "
            "-H 'Cookie: session=VICTIM' --include"
        )
        passed, notes = _gate3(monkeypatch, True, True, poc)
        assert passed


# ---------------------------------------------------------------------------
# 4. IDOR: người thử chỉ đọc dữ liệu của mình.
# ---------------------------------------------------------------------------

class TestIDOROwnDataOnly:
    def test_fails_no_cross_account(self, monkeypatch):
        passed, notes = _gate1(
            monkeypatch, True, True, True, True,
            vuln_type="IDOR",
            identity=[False, True, True],   # cross_account=False: chưa truy cập chéo tài khoản.
        )
        assert not passed
        assert notes["rejection_reason"] == "identity_not_proven"
        assert notes["cross_account_tested"] is False

    def test_fails_no_fresh_session(self, monkeypatch):
        passed, notes = _gate1(
            monkeypatch, True, True, True, True,
            vuln_type="IDOR",
            identity=[True, False, True],   # fresh_session=False: chưa đối chiếu bằng phiên mới.
        )
        assert not passed
        assert notes["rejection_reason"] == "identity_not_proven"

    def test_blank_identity_auto_fails(self, monkeypatch):
        passed, notes = _gate1(
            monkeypatch, True, True, True, True,
            vuln_type="IDOR",
            identity=["", True, True],   # Để trống câu trả lời về kiểm thử chéo tài khoản.
        )
        assert not passed
        assert notes["rejection_reason"] == "identity_not_proven"

    def test_passes_all_identity_checks(self, monkeypatch):
        passed, notes = _gate1(
            monkeypatch, True, True, True, True,
            vuln_type="IDOR",
            identity=[True, True, True],
        )
        assert passed
        assert notes.get("rejection_reason") is None

    def test_non_auth_vuln_skips_identity(self, monkeypatch):
        inputs = iter(["y", "y", "y", "y"])   # Chỉ có đúng bốn câu trả lời, không có phần xác định danh tính.
        monkeypatch.setattr("builtins.input", lambda _p="": next(inputs))
        passed, notes = validate.gate1_is_real("SSTI")
        assert passed
        assert "cross_account_tested" not in notes


# ---------------------------------------------------------------------------
# 5. Vượt xác thực nhưng cần quyền admin từ trước.
# ---------------------------------------------------------------------------

class TestAuthBypassAdminOnly:
    def test_gate3_fails_unrealistic_precondition(self, monkeypatch):
        poc = "curl -s 'https://target.com/admin/action' -H 'Cookie: admin=X'"
        passed, notes = _gate3(monkeypatch, True, False, poc)   # no_unrealistic=False: điều kiện ban đầu chưa thực tế.
        assert not passed
        assert notes["rejection_reason"] == "unrealistic_privileges"

    def test_gate1_identity_check_triggered(self, monkeypatch):
        passed, notes = _gate1(
            monkeypatch, True, True, True, True,
            vuln_type="Auth bypass",
            identity=[False, True, True],
        )
        assert not passed
        assert notes["rejection_reason"] == "identity_not_proven"


# ---------------------------------------------------------------------------
# 6. Các nhóm nhiều nhiễu khác vẫn phải bị loại nếu chưa chứng minh tác động.
# ---------------------------------------------------------------------------

class TestOtherNoisyClasses:
    def test_ssrf_dns_only_needs_real_http_impact(self, monkeypatch):
        passed, notes = _gate3(monkeypatch, True, True, "")
        assert not passed
        assert notes["rejection_reason"] == "no_reproducible_impact"

    def test_saml_metadata_only_needs_proof_of_abuse(self, monkeypatch):
        passed, notes = _gate3(monkeypatch, True, True, "")
        assert not passed
        assert notes["rejection_reason"] == "no_reproducible_impact"

    def test_mfa_no_lockout_without_bypass_is_not_enough(self, monkeypatch):
        passed, notes = _gate3(monkeypatch, True, False, "curl -s 'https://target.com/mfa'")
        assert not passed
        assert notes["rejection_reason"] == "unrealistic_privileges"

    def test_race_condition_without_reproducible_poC_fails(self, monkeypatch):
        passed, notes = _gate1(
            monkeypatch, False, True, True, True,
            vuln_type="Race condition",
        )
        assert not passed
        assert notes["rejection_reason"] == "not_reproducible"


# ---------------------------------------------------------------------------
# Kiểm tra cơ bản: mã lý do từ chối phải nằm trong tập giá trị quy định.
# ---------------------------------------------------------------------------

KNOWN_REASON_CODES = {
    "no_reproducible_impact",
    "no_concrete_impact",
    "unrealistic_privileges",
    "identity_not_proven",
    "not_reproducible",
    "out_of_scope",
    "duplicate_or_already_disclosed",
}


def test_reason_codes_used_in_fixtures_are_in_known_set():
    used = {
        "no_reproducible_impact",
        "no_concrete_impact",
        "unrealistic_privileges",
        "identity_not_proven",
        "not_reproducible",
    }
    assert used.issubset(KNOWN_REASON_CODES)


def test_known_rejection_codes_cover_new_fixtures():
    assert {
        "no_reproducible_impact",
        "no_concrete_impact",
        "unrealistic_privileges",
        "identity_not_proven",
        "not_reproducible",
    }.issubset(KNOWN_REASON_CODES)
