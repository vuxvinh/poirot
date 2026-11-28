"""Kiểm tra hồi quy cho cách đánh giá độ tin cậy của phép thử vượt 403/401.

PR #40 thay cách chuẩn hóa body (_normalize_body cùng các mức CONFIRMED/POSSIBLE/INFORMATIONAL) bằng quy trình xét WAF: lấy phản hồi chặn làm mốc, loại body khớp dấu hiệu WAF, yêu cầu độ dài body khác mốc và tách bypass_hits.txt đã xác nhận khỏi bypass_uncertain.txt cần xem lại. Các test bảo vệ cơ chế mới, tránh bản sửa sau vô tình bỏ bước phân biệt bypass thật với trang chặn, làm phát sinh báo nhầm.
"""

from pathlib import Path


BYPASS_PATH = Path(__file__).resolve().parents[1] / "poirot" / "tools" / "bypass_403.sh"


def test_bypass_probe_baselines_and_compares_against_block_page():
    scanner = BYPASS_PATH.read_text()

    # Lấy phản hồi chặn làm mốc và dùng lại khi so độ khác biệt.
    assert "_sample_block_baseline()" in scanner
    assert ".block_baseline.len" in scanner
    # Hàm kết luận phải xét status, dấu hiệu WAF và chênh lệch độ dài.
    assert "_is_real_bypass()" in scanner
    assert "_WAF_BLOCK_REGEX" in scanner
    # Body phải khác độ dài của phản hồi chặn; chỉ status 200 chưa đủ.
    assert "body_len - bb_len" in scanner or "bb_len - body_len" in scanner


def test_bypass_probe_separates_confirmed_from_uncertain():
    scanner = BYPASS_PATH.read_text()

    # Tách bypass đã xác nhận khỏi trường hợp status 200 nhưng body có thể vẫn là trang chặn.
    assert "bypass_hits.txt" in scanner
    assert "bypass_uncertain.txt" in scanner
    # Tính kết luận cho từng phản hồi, không chỉ tin mã trạng thái.
    assert "_classify_with_analyzer" in scanner or "_is_real_bypass" in scanner
