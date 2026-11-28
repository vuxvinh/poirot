"""Kiểm tra tools/verifier.py: cổng đưa finding vào báo cáo theo nguyên tắc chứng minh được mới cho qua.

Hàm quyết định chính sách decide được thử các nhánh; phần lấy lại bằng chứng và CLI chạy ngoại tuyến bằng monkeypatch poc_bundler.capture cùng gói dữ liệu thật do from-request tạo. conftest đã thêm poirot/tools vào sys.path.
"""

import json
import urllib.error

import pytest

import poc_bundler as poc
import verifier as vf

# Giữ tham chiếu guard chống SSRF cho host ban đầu trước khi fixture autouse thay nó bằng bản giả.
_REAL_HOST_GUARD = vf.initial_host_blocked


@pytest.fixture(autouse=True)
def _offline_ssrf_guard(monkeypatch):
    """Giữ test nhanh và ngoại tuyến vì guard thật sẽ phân giải DNS. Test chuyên về SSRF khôi phục guard thật qua _REAL_HOST_GUARD."""
    monkeypatch.setattr(vf, "initial_host_blocked", lambda url: False)


# ---------------------------------------------------------------------------
# Lõi chính sách: kiểm tra từng nhánh.
# ---------------------------------------------------------------------------


def test_no_bundle_is_unproven():
    v = vf.decide(has_bundle=False, rd=vf.Rederivation(attempted=False))
    assert v.verdict == vf.UNPROVEN and v.reportable is False


def test_not_attempted_is_inconclusive():
    v = vf.decide(True, vf.Rederivation(attempted=False, detail="unsafe method"))
    assert v.verdict == vf.INCONCLUSIVE and v.reportable is False


def test_unreachable_is_inconclusive():
    v = vf.decide(True, vf.Rederivation(attempted=True, reachable=False))
    assert v.verdict == vf.INCONCLUSIVE and v.reportable is False


def test_no_marker_available_is_unproven_not_a_pass():
    """Nguyên tắc chống kết luận không có chứng cứ: gửi lại request được nhưng không có bằng chứng lỗi thì phải UNPROVEN, không âm thầm cho qua."""
    v = vf.decide(True, vf.Rederivation(attempted=True, reachable=True,
                                        marker_available=False))
    assert v.verdict == vf.UNPROVEN and v.reportable is False


def test_marker_present_in_both_is_proven_and_reportable():
    v = vf.decide(True, vf.Rederivation(attempted=True, reachable=True,
                                        marker_available=True, marker_in_baseline=True,
                                        marker_present=True, status=200))
    assert v.verdict == vf.PROVEN and v.reportable is True


def test_marker_absent_from_fresh_is_refuted():
    v = vf.decide(True, vf.Rederivation(attempted=True, reachable=True,
                                        marker_available=True, marker_in_baseline=True,
                                        marker_present=False, status=403))
    assert v.verdict == vf.REFUTED and v.reportable is False


def test_marker_not_in_baseline_is_unproven_not_proven():
    """Chặn PROVEN giả: marker có trong phản hồi mới nhưng không có ở phản hồi gốc đã ghi thì chưa chứng minh được finding này; phải UNPROVEN."""
    v = vf.decide(True, vf.Rederivation(attempted=True, reachable=True,
                                        marker_available=True, marker_in_baseline=False,
                                        marker_present=True, status=200))
    assert v.verdict == vf.UNPROVEN and v.reportable is False


def test_only_proven_is_ever_reportable():
    """Chỉ đúng một verdict được phép chuyển sang báo cáo. Thử mọi tổ hợp đầu vào chính sách để khi thêm verdict mới phải chủ động quyết định nó có được báo cáo hay không."""
    reportable = set()
    for hb in (True, False):
        for att in (True, False):
            for reach in (True, False):
                for avail in (True, False):
                    for base in (True, False):
                        for present in (True, False):
                            v = vf.decide(hb, vf.Rederivation(
                                attempted=att, reachable=reach, marker_available=avail,
                                marker_in_baseline=base, marker_present=present))
                            if v.reportable:
                                reportable.add(v.verdict)
    assert reportable == {vf.PROVEN}


# ---------------------------------------------------------------------------
# resolve_headers: dựng lại header cần dùng.
# ---------------------------------------------------------------------------


def test_resolve_headers_from_env_and_missing():
    hdrs = [("Host", "x"), ("Authorization", "‹redacted:$AUTHORIZATION›")]
    ok, missing = vf.resolve_headers(hdrs, {"AUTHORIZATION": "Bearer real"})
    assert ("Authorization", "Bearer real") in ok and missing == []
    _, missing2 = vf.resolve_headers(hdrs, {})
    assert missing2 == ["AUTHORIZATION"]


# ---------------------------------------------------------------------------
# Helper tạo gói bằng chứng thật nhưng ngoại tuyến.
# ---------------------------------------------------------------------------


def make_bundle(tmp_path, *, method="GET", auth=False, host="api.acme.com",
                resp_body="ok", status="200 OK", resp_headers=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    lines = [f"{method} /r HTTP/1.1", f"Host: {host}"]
    if auth:
        lines.append("Authorization: Bearer SECRET")
    (tmp_path / "req.txt").write_text("\n".join(lines) + "\n\n", encoding="utf-8")
    hdrs = "Content-Type: text/plain"
    if resp_headers:
        hdrs += "\n" + "\n".join(f"{k}: {v}" for k, v in resp_headers.items())
    (tmp_path / "resp.txt").write_text(
        f"HTTP/1.1 {status}\n{hdrs}\n\n{resp_body}", encoding="utf-8")
    out = tmp_path / "bundle"
    poc.main(["from-request", str(tmp_path / "req.txt"), "--response", str(tmp_path / "resp.txt"),
              "--target", "acme.com", "--vuln-class", "idor", "--finding-id", "F-1", "-o", str(out)])
    return str(out)


def fake_capture(body, status=200, headers=None):
    def _c(url, method, hdrs, reqbody, timeout):
        return poc.Exchange(method=method, url=url, response_status=status,
                            response_headers=list((headers or {}).items()),
                            response_body=body, response_body_bytes=body.encode())
    return _c


# ---------------------------------------------------------------------------
# Kiểm tra verify() từ đầu tới cuối, không dùng mạng.
# ---------------------------------------------------------------------------


def test_verify_proven_writes_reportable_record(tmp_path, monkeypatch):
    d = make_bundle(tmp_path, resp_body="the-secret-flag-123")
    monkeypatch.setattr(poc, "capture", fake_capture("...the-secret-flag-123..."))
    rec = vf.verify(d, marker_override="the-secret-flag-123", env={})
    assert rec["verdict"] == vf.PROVEN and rec["reportable"] is True
    saved = json.loads((__import__("pathlib").Path(d) / "verification.json").read_text(encoding="utf-8"))
    assert saved["schema"] == "verification/1" and saved["reportable"] is True


def test_verify_refuted_when_marker_gone(tmp_path, monkeypatch):
    # Marker đã có trong phản hồi gốc nhưng nay không còn.
    d = make_bundle(tmp_path, resp_body="the-secret-flag-123")
    monkeypatch.setattr(poc, "capture", fake_capture("access denied", status=403))
    rec = vf.verify(d, marker_override="the-secret-flag-123", env={})
    assert rec["verdict"] == vf.REFUTED and rec["reportable"] is False


def test_verify_unproven_without_marker(tmp_path, monkeypatch):
    d = make_bundle(tmp_path)
    monkeypatch.setattr(poc, "capture", fake_capture("anything"))
    rec = vf.verify(d, marker_override=None, env={})  # Không có marker ở bất kỳ đâu.
    assert rec["verdict"] == vf.UNPROVEN and rec["reportable"] is False


def test_verify_inconclusive_missing_secret(tmp_path, monkeypatch):
    d = make_bundle(tmp_path, auth=True)   # Authorization trong request.http đã được che.
    monkeypatch.setattr(poc, "capture", fake_capture("x"))  # Không được chạy tới nhánh này.
    rec = vf.verify(d, marker_override="x", env={})  # Môi trường không có AUTHORIZATION.
    assert rec["verdict"] == vf.INCONCLUSIVE and rec["reportable"] is False


def test_verify_inconclusive_unsafe_method(tmp_path):
    d = make_bundle(tmp_path, method="DELETE")
    rec = vf.verify(d, marker_override="x", env={})
    assert rec["verdict"] == vf.INCONCLUSIVE
    assert "DELETE" in rec["reason"]


def test_verify_no_secret_leaks_into_record(tmp_path, monkeypatch):
    d = make_bundle(tmp_path, auth=True, resp_body="ok")
    monkeypatch.setattr(poc, "capture", fake_capture("ok"))
    rec = vf.verify(d, marker_override="ok", env={"AUTHORIZATION": "Bearer TOPSECRET"})
    assert "TOPSECRET" not in json.dumps(rec)


# ---------------------------------------------------------------------------
# CLI và mã thoát của cổng xác minh.
# ---------------------------------------------------------------------------


def test_cli_check_require_proof_blocks_unproven(tmp_path, monkeypatch):
    d = make_bundle(tmp_path)
    monkeypatch.setattr(poc, "capture", fake_capture("whatever"))
    rc = vf.main(["check", d, "--require-proof"])  # Không có marker nên UNPROVEN.
    assert rc == 1


def test_cli_check_proven_passes_gate(tmp_path, monkeypatch):
    d = make_bundle(tmp_path, resp_body="flagX")
    monkeypatch.setattr(poc, "capture", fake_capture("flagX"))
    rc = vf.main(["check", d, "--marker", "flagX", "--require-proof"])
    assert rc == 0


def test_cli_sweep_require_proof_fails_if_any_unproven(tmp_path, monkeypatch):
    make_bundle(tmp_path / "b1", resp_body="q")
    monkeypatch.setattr(poc, "capture", fake_capture("q"))  # Không có marker nên UNPROVEN.
    rc = vf.main(["sweep", str(tmp_path), "--require-proof"])
    assert rc == 1


# ---------------------------------------------------------------------------
# Bản sửa sau review 1: marker phải có cả ở phản hồi GỐC để tránh PROVEN sai.
# ---------------------------------------------------------------------------


def test_marker_only_in_fresh_not_baseline_is_unproven(tmp_path, monkeypatch):
    """Banner hoặc đầu vào được phản chiếu ở lần lấy mới nhưng chưa từng có trong bằng chứng gốc không được tạo verdict PROVEN."""
    d = make_bundle(tmp_path, resp_body="ordinary body")           # Ở đây không có marker.
    monkeypatch.setattr(poc, "capture", fake_capture("Server: nginx banner-XYZ"))
    rec = vf.verify(d, marker_override="banner-XYZ", env={})
    assert rec["verdict"] == vf.UNPROVEN and rec["reportable"] is False


def test_record_binds_to_refetched_response(tmp_path, monkeypatch):
    """Bản ghi phải lưu hash và status của phản hồi vừa lấy lại, không chỉ sao hash của phản hồi gốc."""
    d = make_bundle(tmp_path, resp_body="flagZ")
    monkeypatch.setattr(poc, "capture", fake_capture("flagZ", status=200))
    rec = vf.verify(d, marker_override="flagZ", env={})
    assert rec["verdict"] == vf.PROVEN
    assert rec["rederived_sha256"] == poc.sha256_hex(b"flagZ")
    assert rec["rederived_status"] == 200


# ---------------------------------------------------------------------------
# Bản sửa sau review 2: phải khớp marker trong header để tránh loại sai bằng chứng thật.
# ---------------------------------------------------------------------------


def test_marker_in_response_header_is_proven(tmp_path, monkeypatch):
    """Redirect mở, CORS và Set-Cookie có bằng chứng ở header. Marker nằm trong header của cả phản hồi gốc lẫn mới, dù body rỗng, phải được xử lý là PROVEN theo ca kiểm tra này, không phải REFUTED."""
    payload = "https://evil.example/callback"
    d = make_bundle(tmp_path, resp_body="", resp_headers={"Location": payload}, status="302 Found")
    monkeypatch.setattr(poc, "capture",
                        fake_capture("", status=302, headers={"Location": payload}))
    rec = vf.verify(d, marker_override=payload, env={})
    assert rec["verdict"] == vf.PROVEN and rec["reportable"] is True


# ---------------------------------------------------------------------------
# Bản sửa sau review 3: guard chống SSRF cho host ban đầu và các ca còn thiếu.
# ---------------------------------------------------------------------------


def test_initial_host_guard_holds_inconclusive(tmp_path, monkeypatch):
    monkeypatch.setattr(vf, "initial_host_blocked", _REAL_HOST_GUARD)  # Dùng guard thật.
    d = make_bundle(tmp_path, host="169.254.169.254", resp_body="flag")
    sent = {"n": 0}
    monkeypatch.setattr(poc, "capture", lambda *a, **k: sent.__setitem__("n", 1))
    rec = vf.verify(d, marker_override="flag", env={})
    assert rec["verdict"] == vf.INCONCLUSIVE
    assert sent["n"] == 0  # Không bao giờ gửi tới endpoint metadata cloud.


def test_confirm_unsafe_actually_refires(tmp_path, monkeypatch):
    """Nhánh cho phép: có --confirm-unsafe thì method đổi trạng thái được gửi lại."""
    d = make_bundle(tmp_path, method="DELETE", resp_body="gonezo")
    sent = {"n": 0}
    monkeypatch.setattr(poc, "capture",
                        lambda *a, **k: sent.__setitem__("n", 1) or fake_capture("gonezo")(*a, **k))
    rec = vf.verify(d, marker_override="gonezo", confirm_unsafe=True, env={})
    assert sent["n"] == 1                     # Request thật sự được gửi lại qua bản mô phỏng.
    assert rec["verdict"] == vf.PROVEN


def test_load_marker_precedence():
    # Giá trị override ưu tiên hơn manifest; manifest ưu tiên hơn file sidecar.
    assert vf.load_marker("/nope", {"marker": "m"}, override="o") == "o"
    assert vf.load_marker("/nope", {"marker": "m"}) == "m"


def test_load_marker_sidecar(tmp_path):
    (tmp_path / "marker.txt").write_text("side", encoding="utf-8")
    assert vf.load_marker(str(tmp_path), {}) == "side"
    # Trường trong manifest được ưu tiên hơn sidecar.
    assert vf.load_marker(str(tmp_path), {"marker": "m"}) == "m"


def test_find_bundles_filters_schema(tmp_path):
    good = tmp_path / "a" / "evidence" / "F1"
    good.mkdir(parents=True)
    (good / "bundle.json").write_text(json.dumps({"schema": "poc-bundle/1"}), encoding="utf-8")
    bad = tmp_path / "b"
    bad.mkdir()
    (bad / "bundle.json").write_text(json.dumps({"schema": "other"}), encoding="utf-8")
    found = vf.find_bundles(str(tmp_path))
    assert str(good) in found and str(bad) not in found
