#!/usr/bin/env bash
# shellcheck shell=bash
# =============================================================================
# _dep_hint.sh: gợi ý cài công cụ ngoài còn thiếu theo hệ điều hành.
#
# Được recon_engine.sh và script khác source. Khi scanner không nằm
# trong PATH, pipeline nên chỉ rõ cách cài trên hệ đang dùng
# thay vì chỉ báo chưa cài rồi bỏ qua. Hai helper:
#
# dep_install_hint <tool>: in lệnh macOS/Linux có thụt dòng.
# warn_missing <tool> [what]: gọi log_warn và gợi ý cài.
#
# Dùng uname để ưu tiên hệ thực đang chạy, nhưng luôn
# in cả hai nền tảng để hướng dẫn sao chép vào ticket vẫn có ích.
# =============================================================================

# Nhận diện hệ một lần để xếp lệnh của máy hiện tại trước.
_DEP_OS="$(uname -s 2>/dev/null || echo unknown)"

# Tìm thư mục thật của chính script để lệnh dự phòng trỏ tới
# file tồn tại. Repo đặt tools/ trong poirot/, nên gán cứng
# ./tools/... có thể sai. Đường tuyệt đối vẫn đúng dù
# bên gọi chạy từ thư mục khác.
_DEP_SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
if [ -n "$_DEP_SELF_DIR" ] && [ -f "$_DEP_SELF_DIR/external_arsenal.sh" ]; then
    _DEP_ARSENAL="$_DEP_SELF_DIR/external_arsenal.sh"
else
    # Nếu bố trí đã đổi và không resolve được, báo để người dùng tự tìm
    # thay vì âm thầm đưa một đường dẫn tưởng đúng nhưng không tồn tại.
    _DEP_ARSENAL="poirot/tools/external_arsenal.sh"
fi

dep_install_hint() {
    local tool="$1" mac="" lin="" note=""
    case "$tool" in
        nmap)
            mac="brew install nmap"
            lin="sudo apt install -y nmap    # rpm: sudo dnf install -y nmap" ;;
        ffuf)
            mac="brew install ffuf"
            lin="sudo apt install -y ffuf    # or: GOBIN=\$HOME/go/bin go install github.com/ffuf/ffuf/v2@latest" ;;
        subfinder)
            mac="brew install subfinder"
            lin="GOBIN=\$HOME/go/bin go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest" ;;
        httpx)
            # httpx của Homebrew có thể là CLI Python khác; gợi ý ở đây chọn bản Go cần cho toolkit.
            mac="GOBIN=\$HOME/go/bin go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
            lin="GOBIN=\$HOME/go/bin go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
            note="'brew install httpx' installs a different (Python) tool — use the Go build above" ;;
        nuclei)
            mac="brew install nuclei"
            lin="GOBIN=\$HOME/go/bin go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" ;;
        gau)
            mac="GOBIN=\$HOME/go/bin go install github.com/lc/gau/v2/cmd/gau@latest"
            lin="GOBIN=\$HOME/go/bin go install github.com/lc/gau/v2/cmd/gau@latest" ;;
        katana)
            mac="brew install katana"
            lin="GOBIN=\$HOME/go/bin go install github.com/projectdiscovery/katana/cmd/katana@latest" ;;
        amass)
            mac="brew install amass"
            lin="GOBIN=\$HOME/go/bin go install github.com/owasp-amass/amass/v4/...@master" ;;
        *)
            echo "      See: $_DEP_ARSENAL --install-hint $tool"
            return ;;
    esac
    # In hệ đang dùng trước để tiện sao chép lệnh.
    if [ "$_DEP_OS" = "Linux" ]; then
        echo "      Linux:  $lin"
        echo "      macOS:  $mac"
    else
        echo "      macOS:  $mac"
        echo "      Linux:  $lin"
    fi
    [ -n "$note" ] && echo "      note:   $note"
    return 0
}

# warn_missing <tool> [what-is-skipped] dùng log_warn từ bên gọi;
# nếu chưa định nghĩa thì dùng tiền tố văn bản đơn giản.
warn_missing() {
    local tool="$1" what="${2:-this step}"
    if command -v log_warn >/dev/null 2>&1 || declare -F log_warn >/dev/null 2>&1; then
        log_warn "$tool not installed — skipping $what. Install it:"
    else
        echo "[!] $tool not installed — skipping $what. Install it:" >&2
    fi
    dep_install_hint "$tool"
}
