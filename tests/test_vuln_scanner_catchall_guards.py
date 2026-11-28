"""Kiểm tra hồi quy các bản sửa catch-all, SAML và truyền phiên xác thực trong poirot/tools/vuln_scanner.sh.

Ba lỗi được kiểm tra từng làm scanner thêm hoặc bỏ finding âm thầm mà đầu ra không cho biết độ bao phủ đã đổi. Chạy thủ công dễ không nhận ra hồi quy, nên phải cố định bằng test.

Theo cách của test_vuln_scanner_review_fixes.py: đọc và khẳng định trên mã script, không chạy tiến trình con hoặc gửi mạng.
"""

import re
from pathlib import Path


SCANNER_PATH = Path(__file__).resolve().parents[1] / "poirot" / "tools" / "vuln_scanner.sh"
AUTH_SPLAT = '${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"}'


def _scanner() -> str:
    return SCANNER_PATH.read_text()


def _joined_lines(text: str) -> list[str]:
    """Đọc theo dòng logic: nối các dòng tiếp diễn bằng backslash để một lệnh curl nhiều dòng vẫn được xét như một câu lệnh."""
    return re.sub(r"\\\n\s*", " ", text).splitlines()


def test_catchall_detection_runs_in_the_current_shell():
    """Pipeline head -N file | while read chạy vòng lặp trong subshell. CATCHALL_HOSTS được tích lũy trong đó mất khi thoát, nên bước bỏ qua host không bao giờ dùng được danh sách. Process substitution giữ vòng lặp trong shell hiện tại."""
    scanner = _scanner()

    assert 'done < <(head -10 "$ORDERED_SCAN")' in scanner
    assert 'done < <(head -30 "$ORDERED_SCAN")' in scanner

    # Chỉ kiểm hai vòng lặp tích lũy trạng thái giữa nhiều lượt. Các vòng khác
    # dạng pipeline | while read ở phần SQLi/CMS chỉ dùng biến
    # trong từng lượt, nên subshell của chúng không gây lỗi này và
    # không được làm test thất bại.
    assert 'head -10 "$ORDERED_SCAN" | while' not in scanner
    assert 'head -30 "$ORDERED_SCAN" | while' not in scanner


def test_catchall_match_is_comma_anchored():
    """So kiểu chứa chuỗi *host* không phải so đúng host. Mục https://api.t.com:8443 có thể khiến https://api.t.com bị bỏ qua dù chưa từng bị nhận là catch-all. Cần lưu ranh giới dạng ,host, và khớp đủ hai phía."""
    scanner = _scanner()

    assert 'CATCHALL_HOSTS="${CATCHALL_HOSTS},${host},"' in scanner
    assert 'case "$CATCHALL_HOSTS" in *",${host},"*) continue ;; esac' in scanner

    assert '[[ "$CATCHALL_HOSTS" == *"$host"* ]]' not in scanner, (
        "unanchored substring match reintroduced; use the comma-anchored case"
    )


def test_saml_endpoint_discovery_has_a_control_probe():
    """Chỉ thấy 200/301/302/403 mà không có baseline không đủ kết luận tìm được endpoint SAML: host catch-all có thể trả như vậy cho mọi path. Probe tới path ngẫu nhiên tạo mốc phản hồi khi đường dẫn không tồn tại."""
    scanner = _scanner()

    assert "SAML_CONTROL=$(curl" in scanner
    assert '"${host}/saml-control-$RANDOM$$"' in scanner
    # Phải dùng kết quả probe đối chứng trước khi chạy vòng lặp path.
    control_at = scanner.index("SAML_CONTROL=$(curl")
    loop_at = scanner.index('for SAML_PATH in "/saml/login"')
    assert control_at < loop_at, "control probe must precede the SAML path loop"


def test_saml_endpoint_consumers_read_the_url_field():
    """Dòng endpoints.txt có dạng [INFORMATIONAL] [SAML-ENDPOINT] <url> | HTTP <code>, nên URL nằm ở trường thứ ba. Đọc nhầm trường thứ hai lấy chính nhãn [SAML-ENDPOINT], làm curl lỗi parse URL; nhánh lấy metadata và ACS_URL cho phép thử bỏ chữ ký vì vậy không gửi request nào mà không rõ nguyên nhân."""
    scanner = _scanner()

    assert "[INFORMATIONAL] [SAML-ENDPOINT] ${host}${SAML_PATH}" in scanner
    assert scanner.count("awk '{print $3}'") >= 2
    assert "awk '{print $2}'" not in scanner, (
        "field 2 is the [SAML-ENDPOINT] tag, not the URL"
    )


def test_auth_propagates_to_catchall_and_upload_probes():
    """Bốn probe này từng chạy ẩn danh trong khi các lời gọi lân cận có phiên. Với chức năng sau đăng nhập, probe upload chỉ nhận 401 rồi báo không có finding, không phân biệt được với thật sự không có bề mặt upload."""
    # Các lệnh curl có thể trải nhiều dòng, nên so với bản đã nối
    # backslash-newline. Kiểm từng dòng riêng không thấy phần mở rộng mảng
    # đối số nằm trên dòng vật lý trước đó.
    joined = _joined_lines(_scanner())

    def command_with(needle: str) -> str:
        matches = [ln for ln in joined if needle in ln]
        assert matches, f"anchor vanished from the scanner: {needle!r}"
        return matches[0]

    # Baseline catch-all phải dùng cùng phiên với các probe mà nó làm mốc.
    assert AUTH_SPLAT in command_with('"${host}/non_existent_$(date +%s)"')
    # Vòng probe bề mặt upload.
    assert AUTH_SPLAT in command_with('"$U")" -eq 200')
    # Tìm endpoint SAML.
    assert AUTH_SPLAT in command_with('"${host}${SAML_PATH}" 2>/dev/null')
    # Probe đối chứng SAML.
    assert AUTH_SPLAT in command_with('"${host}/saml-control-$RANDOM$$"')
    # Lấy metadata SAML.
    assert AUTH_SPLAT in command_with("RESP=$(curl -sk --max-time 8")


def test_deliberately_anonymous_probes_stay_anonymous():
    """Hai probe sau KHÔNG được mang phiên đăng nhập, dù thoạt nhìn có vẻ thiếu auth:
    
    - Bỏ bước MFA hỏi trang có truy cập được khi chưa xác thực không; thêm phiên hợp lệ làm phép thử mất ý nghĩa.
    - Thử bỏ chữ ký SAML nhằm giả một lần đăng nhập; gửi lại cùng phiên hợp lệ có thể nhận 200/302 bất kể payload, tạo báo Critical sai.
    
    Test ngăn một lần sửa hàng loạt kiểu thêm mảng auth còn thiếu vô tình làm hỏng cả hai phép kiểm tra này.
    """
    scanner = _scanner()
    lines = scanner.splitlines()

    def line_with(needle: str) -> str:
        matches = [ln for ln in lines if needle in ln]
        assert matches, f"anchor vanished from the scanner: {needle!r}"
        return matches[0]

    assert AUTH_SPLAT not in line_with('"$HOST/$PROTECTED" 2>/dev/null')
    assert AUTH_SPLAT not in line_with('-d "SAMLResponse=${STRIPPED_SAML}"')
