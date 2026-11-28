"""Kiểm tra tools/lead_board.py: chuyển tín hiệu recon tới đúng skill và lưu sổ manh mối lâu dài.

Các yêu cầu chính: mỗi tín hiệu chọn đúng skill hunt-*; ingest lại không xóa tiến độ của lead; bộ nhận diện đường dẫn đặc quyền không báo nhầm vì từ khóa chỉ nằm trong giá trị query.
"""

import pytest

import lead_board as lb  # tests/conftest.py đã thêm thư mục công cụ vào sys.path.


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    """Cho sổ lead dùng thư mục tạm để không chạm dữ liệu memory/leads/ thật."""
    monkeypatch.setattr(lb, "LEADS_DIR", str(tmp_path / "leads"))
    return tmp_path


def _make_recon(tmp_path, urls):
    rd = tmp_path / "recon"
    (rd / "urls").mkdir(parents=True)
    (rd / "urls" / "all.txt").write_text("\n".join(urls) + "\n")
    return str(rd)


def test_routing_maps_signals_to_skills(isolated):
    rd = _make_recon(isolated, [
        "https://t.example/api/v2/users?id=1001",       # Chuyển tới hunt-idor.
        "https://t.example/graphql",                     # Chuyển tới hunt-graphql.
        "https://t.example/fetch?url=https://internal",  # Chuyển tới hunt-ssrf.
        "https://t.example/static/app.js.map",           # Chuyển tới hunt-source-leak.
        "https://t.example/saml2/acs",                   # Chuyển tới hunt-saml.
        "https://t.example/api/chat",                    # Chuyển tới hunt-llm-ai.
    ])
    skills = {l["skill"] for l in lb.ingest("t.example", rd)}
    for expected in ("hunt-idor", "hunt-graphql", "hunt-ssrf",
                     "hunt-source-leak", "hunt-saml", "hunt-llm-ai"):
        assert expected in skills, f"{expected} not routed; got {sorted(skills)}"


def test_reingest_preserves_status_and_dedups(isolated):
    rd = _make_recon(isolated, ["https://t.example/graphql"])
    leads = lb.ingest("t.example", rd)
    n = len(leads)
    gid = next(l["id"] for l in leads if l["skill"] == "hunt-graphql")

    lb.touch("t.example", gid, "investigating", "introspection open")

    leads2 = lb.ingest("t.example", rd)               # Chạy lại với cùng dữ liệu recon.
    assert len(leads2) == n                            # Loại trùng: số lead không tăng.
    g = next(l for l in leads2 if l["id"] == gid)
    assert g["status"] == "investigating"              # Giữ nguyên tiến độ đã ghi.
    assert g["note"] == "introspection open"


def test_privileged_path_not_triggered_by_query_value(isolated):
    # dashboard chỉ nằm trong query, không phải path, nên không tạo lead vượt xác thực.
    rd = _make_recon(isolated, ["https://t.example/login?next=/dashboard"])
    skills = {l["skill"] for l in lb.ingest("t.example", rd)}
    assert "hunt-auth-bypass" not in skills
    assert "hunt-open-redirect" in skills              # Đây mới là tín hiệu thật cần nhận diện.


def test_touch_unknown_lead_is_safe(isolated):
    rd = _make_recon(isolated, ["https://t.example/graphql"])
    lb.ingest("t.example", rd)
    lb.touch("t.example", "lb-doesnotexist", "killed", None)  # Không được phát sinh ngoại lệ.
    leads = lb.load_ledger("t.example")
    assert all(l["status"] != "killed" for l in leads)
