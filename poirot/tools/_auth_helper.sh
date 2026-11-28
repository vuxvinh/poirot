#!/bin/bash
# =============================================================================
# Helper xác thực, được source bởi recon_engine.sh, vuln_scanner.sh và full_hunt.sh theo nguồn.
#
# Đọc POIROT_AUTH_HEADERS gồm các dòng Name: value và
# POIROT_SESSION_ID từ môi trường, cung cấp lại dưới dạng:
#
# Mảng Bash BB_AUTH_ARGS gồm các cặp -H và giá trị header.
# BB_AUTH_SESSION_ID là hash hex 12 ký tự có thể ghi log thay cho secret.
#
# Bên gọi mở rộng mảng khi gọi curl/httpx/katana/nuclei/ffuf.
#
# Ví dụ curl nhận BB_AUTH_ARGS rồi URL; dùng cách mở rộng có kiểm mảng rỗng như mã bên dưới.
# nuclei cũng nhận cùng mảng header để giữ phiên nhất quán.
#
# Cách mở rộng dài là có chủ ý: Bash 3.2 trên macOS có thể dừng dưới set -u
# nếu mở rộng trực tiếp mảng BB_AUTH_ARGS rỗng.
# Phiên rỗng tạo mảng rỗng nên giữ hành vi kiểm thử ẩn danh.
# Tương thích Bash 3.2 theo môi trường nguồn kiểm tra.
# =============================================================================

# Chỉ dùng bằng source, không chạy độc lập.
[ "${BASH_SOURCE[0]}" = "$0" ] && {
    echo "auth_helper.sh must be sourced, not executed" >&2
    return 1 2>/dev/null || exit 1
}

BB_AUTH_ARGS=()
BB_AUTH_SESSION_ID="${POIROT_SESSION_ID:-}"

if [ -n "${POIROT_AUTH_HEADERS:-}" ]; then
    # Đọc header từng dòng vào mảng bằng here-string và read
    # để hỗ trợ Bash 3.2 không có mapfile.
    while IFS= read -r _bb_h; do
        # Bỏ mục rỗng hoặc comment.
        case "$_bb_h" in
            ''|'#'*) continue ;;
        esac
        # Từ chối header có CR để chặn chèn header
        # khi lớp trên xử lý môi trường không đúng. LF không nằm
        # bên trong một dòng riêng mà read đã tách.
        case "$_bb_h" in
            *$'\r'*) continue ;;
        esac
        BB_AUTH_ARGS+=(-H "$_bb_h")
    done <<< "$POIROT_AUTH_HEADERS"
    unset _bb_h

    # Tính session_id nếu bên gọi chưa export sẵn.
    # Thử shasum trên macOS, sha256sum trên Linux rồi md5sum cuối cùng
    # để có mã ổn định; không có công cụ băm thì để rỗng. MD5 không tương đương SHA-256.
    if [ -z "$BB_AUTH_SESSION_ID" ]; then
        _bb_hash=""
        if command -v shasum >/dev/null 2>&1; then
            _bb_hash=$(printf '%s' "$POIROT_AUTH_HEADERS" | LC_ALL=C sort | shasum -a 256 2>/dev/null | cut -c1-12)
        elif command -v sha256sum >/dev/null 2>&1; then
            _bb_hash=$(printf '%s' "$POIROT_AUTH_HEADERS" | LC_ALL=C sort | sha256sum 2>/dev/null | cut -c1-12)
        fi
        BB_AUTH_SESSION_ID="$_bb_hash"
        export POIROT_SESSION_ID="$_bb_hash"
        unset _bb_hash
    fi
fi

# Banner chỉ hiện session_id, không hiện giá trị header thô.
bb_auth_banner() {
    if [ -n "$BB_AUTH_SESSION_ID" ]; then
        echo "[auth] session=$BB_AUTH_SESSION_ID headers=$(( ${#BB_AUTH_ARGS[@]} / 2 ))"
    fi
}

# Trả True nếu phiên này có thông tin xác thực.
bb_auth_active() {
    [ "${#BB_AUTH_ARGS[@]}" -gt 0 ]
}
