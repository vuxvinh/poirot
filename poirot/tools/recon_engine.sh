#!/bin/bash
# =============================================================================
# Engine recon mở rộng.
# Pipeline thu thập bề mặt cho mục tiêu bug bounty.
# Cách dùng: ./recon_engine.sh <target-domain> [--quick]
# =============================================================================

set -o pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log_ok()    { echo -e "${GREEN}[+]${NC} $1"; }
log_err()   { echo -e "${RED}[-]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $1"; }
log_info()  { echo -e "${CYAN}[*]${NC} $1"; }
log_step()  { echo -e "    ${CYAN}[>]${NC} $1"; }
log_done()  { echo -e "    ${GREEN}[✓]${NC} $1"; }
log_vuln()  { echo -e "    ${RED}[VULN]${NC} $1"; }

TARGET="${1:?Usage: $0 <target> [--quick]  (target = FQDN, IP, CIDR, or path to a file of domains/hosts)}"
QUICK_MODE="${2:-}"
BASE_DIR="$(cd "$(dirname "$0")/.." && pwd)"

# Đọc POIROT_AUTH_HEADERS/POIROT_SESSION_ID để dùng phiên xác thực
# qua mảng BB_AUTH_ARGS gồm cặp -H/giá trị. Phiên rỗng không đổi hành vi.
# shellcheck source=tools/_auth_helper.sh
. "$(dirname "$0")/_auth_helper.sh"

# Gợi ý cài theo hệ điều hành qua dep_install_hint/warn_missing khi thiếu tool.
# shellcheck source=tools/_dep_hint.sh
. "$(dirname "$0")/_dep_hint.sh"

# Nếu target là file thường đọc được, xem nội dung là danh sách host
# đã chuẩn bị theo scope, mỗi dòng một host, chấp nhận comment #.
# Hữu ích khi chương trình không cho wildcard nên không cần tìm thêm subdomain.
# Lấy basename file làm tên thư mục kết quả để tách các danh sách.
if [ -f "$TARGET" ] && [ -r "$TARGET" ]; then
    TARGET_TYPE="list"
    LIST_FILE="$TARGET"
    TARGET="$(basename "$LIST_FILE")"
    TARGET="${TARGET%.*}"
fi

# ── Chuẩn hóa URL/host/host:port thành host thuần và port tùy chọn ──
# Scanner cần 9am.io thay vì https://9am.io/; thiếu chuẩn hóa từng
# làm nmap quét không ra host và ghi thư mục recon/https:/9am.io sai.
# Dùng cách hiểu tương ứng tools/target_normalize.py, được test đối chiếu.
# Đặt TARGET là host chữ thường, TARGET_PORT rỗng nếu không có;
# bỏ qua target dạng file vì TARGET của nó đã là basename.
TARGET_PORT=""
_normalize_target() {
    local s="$1"
    # Bỏ khoảng trắng đầu/cuối.
    s="${s#"${s%%[![:space:]]*}"}"; s="${s%"${s##*[![:space:]]}"}"
    # Bỏ scheme://.
    shopt -s nocasematch
    [[ "$s" =~ ^[a-z][a-z0-9+.-]*:// ]] && s="${s#*://}"
    shopt -u nocasematch
    # Bỏ path/query/fragment.
    s="${s%%[/?#]*}"
    # Bỏ userinfo user:pass@ để giữ host.
    s="${s##*@}"
    local host="$s" port=""
    if [[ "$s" == \[*\]* ]]; then                 # IPv6 có ngoặc, có thể kèm port.
        host="${s#\[}"; host="${host%%\]*}"
        local rest="${s##*\]}"
        [[ "$rest" =~ ^:([0-9]+)$ ]] && port="${BASH_REMATCH[1]}"
    elif [[ "$s" == *:*:* ]]; then                 # IPv6 thuần, giữ nguyên.
        host="$s"
    elif [[ "$s" =~ ^(.+):([0-9]+)$ ]]; then       # Dạng host kèm port.
        host="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[2]}"
    fi
    while [[ "$host" == *. ]]; do host="${host%.}"; done   # Bỏ mọi dấu chấm cuối, khớp rstrip của Python.
    host="$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')"
    TARGET="$host"; TARGET_PORT="$port"
}
# Chỉ chuẩn hóa hostname/URL. CIDR phải giữ /NN, không xem như path;
# target danh sách file đã có basename phù hợp.
if [ "${TARGET_TYPE:-}" != "list" ] && [ "${TARGET_TYPE:-}" != "cidr" ] \
   && ! [[ "$TARGET" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]]; then
    _normalize_target "$TARGET"
fi

RECON_DIR="${RECON_OUT_DIR:-$BASE_DIR/recon/$TARGET}"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
THREADS="${BB_THREADS:-50}"
RATE_LIMIT="${BB_RATE_LIMIT:-150}"  # Số request mỗi giây.

# shellcheck source=tools/banner.sh
. "$(dirname "$0")/banner.sh"
print_banner "Recon Engine · Bug Bounty" "$TARGET" \
    "Subdomain enum|subfinder · amass · crt.sh · wayback" \
    "Live probe|httpx + dnsx with tech fingerprinting" \
    "URL crawl|katana · gau · waybackurls" \
    "Templates|nuclei sweep (optional)"

# Ưu tiên tool Go trong ~/go/bin.
export PATH="$HOME/go/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

# Tương thích macOS: thiếu GNU timeout thì dùng gtimeout hoặc nhánh chạy không wrapper theo mã.
if ! command -v timeout &>/dev/null; then
    if command -v gtimeout &>/dev/null; then
        timeout() { gtimeout "$@"; }
        export -f timeout
    else
        timeout() { shift; "$@"; }
        export -f timeout
    fi
fi

# ── Nhận loại target từ hunt.py hoặc tự phát hiện ──
# local gồm loopback/private RFC-1918/*.local, không tìm subdomain public.
_detect_target_type() {
    local t="$1"
    # Nhận CIDR trước để 10.0.0.0/24 là dải mạng, không phải host local đơn.
    if   [[ "$t" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]]; then echo "cidr"
    elif [[ "$t" == "localhost" || "$t" == "ip6-localhost" || "$t" == "::1" ]]; then echo "local"
    elif [[ "$t" == *.localhost || "$t" == *.local ]];         then echo "local"
    elif [[ "$t" =~ ^127\. ]];                                 then echo "local"
    elif [[ "$t" =~ ^10\. ]];                                  then echo "local"
    elif [[ "$t" =~ ^192\.168\. ]];                            then echo "local"
    elif [[ "$t" =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]];          then echo "local"
    elif [[ "$t" =~ ^169\.254\. ]];                            then echo "local"
    elif [[ "$t" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]];        then echo "ip"
    else echo "domain"; fi
}

_expand_cidr_hosts() {
    local target="$1"
    python3 - "$target" <<'PY'
import ipaddress
import itertools
import sys

network = ipaddress.ip_network(sys.argv[1], strict=False)
hosts = [str(host) for host in itertools.islice(network.hosts(), 254)]
if not hosts:
    hosts = [str(network.network_address)]
print("\n".join(hosts))
PY
}
TARGET_TYPE="${TARGET_TYPE:-$(_detect_target_type "$TARGET")}"

# Từ chối target rỗng sau chuẩn hóa hoặc chứa dấu path traversal
# để RECON_DIR không thoát recon/. Đây là lớp bổ sung cho
# safe_target_dirname phía Python. CIDR hợp lệ có dấu / riêng của nó.
if [ "$TARGET_TYPE" != "list" ] && [ "$TARGET_TYPE" != "cidr" ]; then
    if [ -z "$TARGET" ] || [ "$TARGET" = "." ] || [[ "$TARGET" == */* ]] || [[ "$TARGET" == *..* ]]; then
        echo "[-] Refusing unsafe/empty target '$1' after normalization" >&2
        exit 2
    fi
fi

# Hook debug/test in target đã parse rồi dừng trước mọi quét.
# Dùng recon_engine.sh <target> --normalize-only để xem chuẩn hóa.
if [ "$QUICK_MODE" = "--normalize-only" ] || [ "${BB_NORMALIZE_ONLY:-0}" = "1" ]; then
    printf 'host=%s\nport=%s\ntype=%s\n' "$TARGET" "$TARGET_PORT" "$TARGET_TYPE"
    exit 0
fi

# IP/CIDR/local luôn scope-lock, không cần tìm thêm subdomain.
if [ "$TARGET_TYPE" = "ip" ] || [ "$TARGET_TYPE" = "cidr" ] || [ "$TARGET_TYPE" = "local" ]; then
    SCOPE_LOCK=1
fi

# Resolve đúng binary httpx của ProjectDiscovery, không nhầm CLI Python
# cùng tên có thể nằm ở /opt/homebrew/bin/httpx qua Homebrew.
# Bản Python không nhận -silent/-tech-detect và có thể báo No such option,
# khiến kết quả live host bằng 0 nếu PATH ưu tiên nhầm
# dù đã export đường Go phía trên.
#
# Đầu ra -version của bản ProjectDiscovery có chuỗi projectdiscovery
# để phân biệt với CLI Python. Nếu không tìm được bản đúng thì
# giữ tên httpx làm dự phòng để đường báo thiếu công cụ hiện có
# vẫn đưa lỗi rõ, không giả là quét thành công.
_resolve_pd_httpx() {
    local cand
    for cand in \
        "$HOME/go/bin/httpx" \
        "/opt/homebrew/bin/httpx" \
        "/usr/local/bin/httpx" \
        "$(command -v httpx 2>/dev/null)"; do
        [ -z "$cand" ] && continue
        [ -x "$cand" ] || continue
        if "$cand" -version 2>&1 | grep -qi "projectdiscovery"; then
            echo "$cand"; return 0
        fi
    done
    echo "httpx"
    return 1
}
HTTPX_BIN="$(_resolve_pd_httpx || true)"
if ! "$HTTPX_BIN" -version 2>&1 | grep -qi "projectdiscovery"; then
    echo "[!] WARNING: ProjectDiscovery httpx not found on PATH. Live-host probing will fail." >&2
    dep_install_hint httpx >&2
fi
export HTTPX_BIN

mkdir -p "$RECON_DIR"/{subdomains,live,ports,urls,js,dirs,params}

# Gộp kết quả subdomain thu được một phần khi thoát sớm, chẳng hạn watchdog dừng.
_emergency_merge_subs() {
    if [ ! -s "$RECON_DIR/subdomains/all.txt" ] && \
       ls "$RECON_DIR/subdomains/"*.txt &>/dev/null; then
        cat "$RECON_DIR/subdomains/"*.txt 2>/dev/null \
            | tr '[:upper:]' '[:lower:]' \
            | sed 's/^\*\.//' \
            | grep -E "^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}$" \
            | sort -u > "$RECON_DIR/subdomains/all.txt" 2>/dev/null || true
    fi
}
trap _emergency_merge_subs EXIT

echo "============================================="
echo "  Recon Engine — $TARGET"
echo "  Output: $RECON_DIR/"
echo "  Mode: $([ "$QUICK_MODE" = "--quick" ] && echo "Quick" || echo "Full")"
echo "  Time: $(date)"
bb_auth_active && bb_auth_banner
echo "============================================="
echo ""

# ============================================================
# Kiểm DNS wildcard trước phase 1, tránh thử hàng nghìn tên
# đều phân giải về cùng một IP.
# Hỏi ba nhãn ngẫu nhiên dưới domain; từ hai nhãn phân giải được
# thì đánh dấu có dấu hiệu wildcard A. Lưu subdomains/wildcard_dns.json
# để bước sau có thể lọc các tên brute-force có A record
# khớp WILDCARD_DNS_IP, giảm probe host giả trên
# zone CDN hoặc domain parking theo kinh nghiệm nguồn. Đây là phép sàng lọc, không mô tả mọi kiểu wildcard.
# Bỏ cho IP/CIDR/file list vì không có apex phù hợp, hoặc
# khi không có dig trong PATH.
# ============================================================
_detect_dns_wildcard() {
    local apex="$1" hits=0 r1 r2 r3
    [ -z "$apex" ] && return
    [[ "$apex" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ]] && return
    if ! command -v dig &>/dev/null; then return; fi
    r1=$(dig +short +time=2 +tries=1 "bb-no-such-$RANDOM-$RANDOM.$apex" A 2>/dev/null | head -1)
    r2=$(dig +short +time=2 +tries=1 "bb-no-such-$RANDOM-$RANDOM.$apex" A 2>/dev/null | head -1)
    r3=$(dig +short +time=2 +tries=1 "bb-no-such-$RANDOM-$RANDOM.$apex" A 2>/dev/null | head -1)
    [ -n "$r1" ] && hits=$((hits+1))
    [ -n "$r2" ] && hits=$((hits+1))
    [ -n "$r3" ] && hits=$((hits+1))
    if [ "$hits" -ge 2 ]; then
        export WILDCARD_DNS=1
        export WILDCARD_DNS_IP="$r1"
        log_warn "DNS wildcard detected on $apex (random labels resolved to $r1) — brute-forced subs will collapse to wildcard_ip"
        cat > "$RECON_DIR/subdomains/wildcard_dns.json" <<EOF
{"target":"$apex","wildcard":true,"wildcard_ip":"${WILDCARD_DNS_IP:-}","detected_at":"$(date -u +%Y-%m-%dT%H:%M:%SZ)","note":"random labels resolved — brute-forced subs that resolve to wildcard_ip should be filtered before httpx live-probe to avoid wasted dirsearch on dead hosts."}
EOF
    fi
}
if [ "${TARGET_TYPE:-domain}" = "domain" ]; then
    _detect_dns_wildcard "$TARGET"
fi

# ============================================================
# Phase 1: tìm subdomain, hoặc tìm host với IP/CIDR.
# ============================================================
log_info "Phase 1: Subdomain Enumeration"

# ── Target là danh sách thì đọc file trực tiếp, bỏ bước tìm subdomain ──
if [ "$TARGET_TYPE" = "list" ]; then
    log_info "Domain-list target — loading $LIST_FILE (skipping subdomain enum)"
    grep -vE '^[[:space:]]*(#|$)' "$LIST_FILE" \
        | tr -d '\r' \
        | tr '[:upper:]' '[:lower:]' \
        | sed 's/^\*\.//' \
        | awk 'NF' \
        | sort -u > "$RECON_DIR/subdomains/all.txt"
    LIST_COUNT=$(wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null || echo 0)
    if [ "$LIST_COUNT" -eq 0 ]; then
        log_err "Domain list $LIST_FILE has no usable entries — aborting"
        exit 1
    fi
    log_ok "Loaded $LIST_COUNT host(s) from list"
    SCOPE_LOCK=1
elif [ "$TARGET_TYPE" = "cidr" ]; then
    log_info "CIDR target — running nmap ping sweep to discover live hosts"
    if command -v nmap &>/dev/null; then
        nmap -sn "$TARGET" -oG - 2>/dev/null \
            | awk '/Up$/{print $2}' \
            > "$RECON_DIR/subdomains/all.txt" || true
        LIVE_COUNT=$(wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null || echo 0)
        if [ "$LIVE_COUNT" -eq 0 ]; then
            log_warn "nmap did not identify live hosts — expanding the CIDR locally for downstream probing"
            _expand_cidr_hosts "$TARGET" > "$RECON_DIR/subdomains/all.txt"
        fi
        log_ok "CIDR sweep: $(wc -l < "$RECON_DIR/subdomains/all.txt") live host(s) discovered"
    else
        log_warn "nmap not installed — expanding the CIDR locally for downstream probing"
        _expand_cidr_hosts "$TARGET" > "$RECON_DIR/subdomains/all.txt"
    fi
    # Bỏ tool enum và chuyển sang probe host.
elif [ "$TARGET_TYPE" = "ip" ] || [ "$TARGET_TYPE" = "local" ]; then
    if [ "$TARGET_TYPE" = "local" ]; then
        log_info "Local/private target — skipping subdomain enum, crt.sh and wayback (no public data)"
    else
        log_info "Single IP target — skipping subdomain enumeration"
    fi
    # Thêm chính host[:port] đã chỉ định để httpx tới đúng
    # ứng dụng như localhost:3000, không chỉ cổng 80/443.
    echo "${TARGET}${TARGET_PORT:+:$TARGET_PORT}" > "$RECON_DIR/subdomains/all.txt"
else

# Subfinder: nguồn thụ động, nhanh theo cách dùng này.
if command -v subfinder &>/dev/null; then
    log_step "Running subfinder..."
    subfinder -d "$TARGET" -silent -all -t 50 -o "$RECON_DIR/subdomains/subfinder.txt" 2>/dev/null || true
    log_done "subfinder: $(wc -l < "$RECON_DIR/subdomains/subfinder.txt" 2>/dev/null || echo 0) subdomains"
else
    warn_missing subfinder "subdomain enumeration"
fi

# Amass ở chế độ thụ động.
if command -v amass &>/dev/null && [ "$QUICK_MODE" != "--quick" ]; then
    log_step "Running amass (passive, 5min timeout)..."
    timeout 300 amass enum -passive -d "$TARGET" -o "$RECON_DIR/subdomains/amass.txt" 2>/dev/null || true
    # Bảo đảm file đầu ra tồn tại kể cả khi amass lỗi.
    [ ! -f "$RECON_DIR/subdomains/amass.txt" ] && touch "$RECON_DIR/subdomains/amass.txt"
    log_done "amass: $(wc -l < "$RECON_DIR/subdomains/amass.txt" 2>/dev/null || echo 0) subdomains"
else
    [ "$QUICK_MODE" = "--quick" ] && log_warn "Skipping amass (quick mode)"
fi

# crt.sh: dữ liệu certificate transparency.
log_step "Querying crt.sh..."
curl -s "https://crt.sh/?q=%25.$TARGET&output=json" 2>/dev/null \
    | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    names = set()
    for entry in data:
        for name in entry.get('name_value', '').split('\n'):
            name = name.strip().lower()
            if name and '*' not in name and name.endswith('.$TARGET'):
                names.add(name)
            elif name and '*' not in name and '.' in name:
                names.add(name)
    for n in sorted(names):
        print(n)
except: pass
" > "$RECON_DIR/subdomains/crtsh.txt" 2>/dev/null || true
log_done "crt.sh: $(wc -l < "$RECON_DIR/subdomains/crtsh.txt" 2>/dev/null || echo 0) subdomains"

# Subdomain từ kho Wayback.
log_step "Querying Wayback Machine for subdomains..."
curl -s "https://web.archive.org/cdx/search/cdx?url=*.$TARGET/*&output=text&fl=original&collapse=urlkey" 2>/dev/null \
    | sed -nE "s|.*://([a-zA-Z0-9._-]+\.$TARGET).*|\1|p" \
    | sort -u > "$RECON_DIR/subdomains/wayback_subs.txt" 2>/dev/null || true
log_done "wayback: $(wc -l < "$RECON_DIR/subdomains/wayback_subs.txt" 2>/dev/null || echo 0) subdomains"

# Gộp và loại trùng subdomain.
cat "$RECON_DIR/subdomains/"*.txt 2>/dev/null | sort -u > "$RECON_DIR/subdomains/all.txt"
TOTAL_SUBS=$(wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null || echo 0)
log_ok "Total unique subdomains: $TOTAL_SUBS"

# Luôn giữ seed host. Host nhiều cấp, tên nội bộ hoặc zone chỉ có DNS
# có thể không xuất hiện ở nguồn enum thụ động trong khi app
# lại nằm ngay trên seed, tương tự cách thêm IP/local phía trên.
echo "${TARGET}${TARGET_PORT:+:$TARGET_PORT}" >> "$RECON_DIR/subdomains/all.txt"
sort -u -o "$RECON_DIR/subdomains/all.txt" "$RECON_DIR/subdomains/all.txt"
TOTAL_SUBS=$(wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null || echo 0)
log_ok "Seed host included; probe list now: $TOTAL_SUBS host(s)"

fi  # Kết thúc nhánh tìm subdomain chỉ dành cho domain.

# ============================================================
# Giai đoạn 2: thăm dò HTTP.
# ============================================================
echo ""
log_info "Phase 2: HTTP Probing"

if [ -x "$HTTPX_BIN" ] && [ -s "$RECON_DIR/subdomains/all.txt" ]; then
    log_step "Probing with httpx (status, title, tech, content-length)..."
    # Khi SCOPE_ENFORCED=1 do hunt.py truyền với ScopeChecker,
    # đặc biệt đường agent được nguồn mô tả, không tự theo redirect.
    # Host trong scope có thể trả 302 tới host ngoài phạm vi
    # và httpx nếu theo sẽ gửi lưu lượng tới tài sản chưa được phép.
    # Vẫn ghi status/Location để người dùng xem
    # nhưng không tự tải đích chuyển hướng ở bước này.
    HTTPX_REDIRECT_ARGS=(-follow-redirects)
    if [ "${SCOPE_ENFORCED:-0}" = "1" ]; then
        HTTPX_REDIRECT_ARGS=()
        log_info "Scope enforcement on: httpx redirect-following disabled (no off-scope hops)"
    fi
    "$HTTPX_BIN" -l "$RECON_DIR/subdomains/all.txt" \
        -silent \
        -status-code \
        -title \
        -tech-detect \
        -content-length \
        ${HTTPX_REDIRECT_ARGS[@]+"${HTTPX_REDIRECT_ARGS[@]}"} \
        -threads "$THREADS" \
        -rate-limit "$RATE_LIMIT" \
        ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} \
        -o "$RECON_DIR/live/httpx_full.txt" 2>/dev/null || true

    # Trích URL thuần cho công cụ sau.
    awk '{print $1}' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/urls.txt" 2>/dev/null || true

    LIVE_COUNT=$(wc -l < "$RECON_DIR/live/urls.txt" 2>/dev/null || echo 0)
    log_done "Live hosts: $LIVE_COUNT"

    # Tách nhóm theo mã trạng thái.
    grep '\[200\]' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_200.txt" 2>/dev/null || true
    grep '\[30[12]\]' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_3xx.txt" 2>/dev/null || true
    grep '\[403\]' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_403.txt" 2>/dev/null || true
    grep '\[401\]' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_401.txt" 2>/dev/null || true

    log_done "200 OK: $(wc -l < "$RECON_DIR/live/status_200.txt" 2>/dev/null || echo 0)"
    log_done "3xx Redirect: $(wc -l < "$RECON_DIR/live/status_3xx.txt" 2>/dev/null || echo 0)"
    log_done "403 Forbidden: $(wc -l < "$RECON_DIR/live/status_403.txt" 2>/dev/null || echo 0)"
    log_done "401 Auth Required: $(wc -l < "$RECON_DIR/live/status_401.txt" 2>/dev/null || echo 0)"
else
    if ! [ -x "$HTTPX_BIN" ]; then
        warn_missing httpx "HTTP probing"
    else
        log_warn "No hosts to probe (empty subdomains/all.txt) — skipping HTTP probing"
    fi
fi

# ============================================================
# Phase 3: kiểm tra cổng.
# ============================================================
echo ""
log_info "Phase 3: Port Scanning"

if command -v nmap &>/dev/null; then
    log_step "Running nmap (top 1000 ports) on $TARGET..."
    nmap -sV --top-ports 1000 -T4 --open "$TARGET" \
        -oN "$RECON_DIR/ports/nmap_results.txt" \
        -oG "$RECON_DIR/ports/nmap_greppable.txt" 2>/dev/null || true
    log_done "Nmap scan complete"

    # Trích cổng mở theo cách tương thích macOS, không dùng grep -P.
    grep "open" "$RECON_DIR/ports/nmap_greppable.txt" 2>/dev/null \
        | sed -nE 's/.*[^0-9]([0-9]+)\/open.*/\1\/open/p' \
        | sort -u > "$RECON_DIR/ports/open_ports.txt" 2>/dev/null || true
    log_done "Open ports: $(wc -l < "$RECON_DIR/ports/open_ports.txt" 2>/dev/null || echo 0)"
else
    warn_missing nmap "port scan"
fi

# ============================================================
# Giai đoạn 4: thu thập URL.
# ============================================================
echo ""
log_info "Phase 4: URL Collection"

# GAU lấy URL từ các kho công khai hỗ trợ như Wayback/Common Crawl/OTX/urlscan.
# Host local/private không có kho archive public hữu ích nên chuyển crawl chủ động.
if [ "$TARGET_TYPE" = "local" ]; then
    log_info "Local target — skipping gau/wayback (no historical data); relying on katana crawl"
elif command -v gau &>/dev/null; then
    log_step "Running gau (historical URLs)..."
    echo "$TARGET" | gau --threads 20 --o "$RECON_DIR/urls/gau.txt" 2>/dev/null || \
    echo "$TARGET" | gau > "$RECON_DIR/urls/gau.txt" 2>/dev/null || true
    log_done "gau: $(wc -l < "$RECON_DIR/urls/gau.txt" 2>/dev/null || echo 0) URLs"
else
    log_warn "gau not installed — using wayback fallback. To install gau:"
    dep_install_hint gau
    curl -s "https://web.archive.org/cdx/search/cdx?url=*.$TARGET/*&output=text&fl=original&collapse=urlkey&limit=5000" \
        > "$RECON_DIR/urls/wayback.txt" 2>/dev/null || true
    log_done "wayback: $(wc -l < "$RECON_DIR/urls/wayback.txt" 2>/dev/null || echo 0) URLs"
fi

# Katana crawl host sống với trần năm phút để tránh đi mãi
# trên website nhiều nội dung như báo/video.
if command -v katana &>/dev/null && [ -s "$RECON_DIR/live/urls.txt" ]; then
    log_step "Running katana (active crawl, 5min cap, top 50 hosts)..."
    head -50 "$RECON_DIR/live/urls.txt" > "$RECON_DIR/urls/katana_targets.txt"
    timeout 300 katana \
        -list "$RECON_DIR/urls/katana_targets.txt" \
        -d 3 -jc -kf all -silent \
        -c 50 -p 20 \
        ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} \
        -o "$RECON_DIR/urls/katana.txt" 2>/dev/null || true
    log_done "katana: $(wc -l < "$RECON_DIR/urls/katana.txt" 2>/dev/null || echo 0) URLs"
fi

# Gộp URL từ các nguồn.
cat "$RECON_DIR/urls/"*.txt 2>/dev/null | sort -u > "$RECON_DIR/urls/all.txt" 2>/dev/null || true
log_done "Total unique URLs: $(wc -l < "$RECON_DIR/urls/all.txt" 2>/dev/null || echo 0)"

# Lọc URL đáng chú ý.
if [ -s "$RECON_DIR/urls/all.txt" ]; then
    # URL có tham số là điểm đặt giả thuyết injection.
    grep '?' "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/with_params.txt" 2>/dev/null || true
    log_done "URLs with parameters: $(wc -l < "$RECON_DIR/urls/with_params.txt" 2>/dev/null || echo 0)"

    # Các file JavaScript.
    grep -iE '\.js(\?|$)' "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/js_files.txt" 2>/dev/null || true
    log_done "JS files: $(wc -l < "$RECON_DIR/urls/js_files.txt" 2>/dev/null || echo 0)"

    # Các endpoint API.
    grep -iE '(/api/|/v[0-9]+/|/graphql|/rest/)' "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/api_endpoints.txt" 2>/dev/null || true
    log_done "API endpoints: $(wc -l < "$RECON_DIR/urls/api_endpoints.txt" 2>/dev/null || echo 0)"

    # Path có khả năng chứa dữ liệu nhạy cảm.
    grep -iE '\.(env|config|xml|json|yaml|yml|bak|backup|old|orig|sql|db|log|txt|conf|ini|htaccess|htpasswd|git)' \
        "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/sensitive_paths.txt" 2>/dev/null || true
    log_done "Sensitive paths: $(wc -l < "$RECON_DIR/urls/sensitive_paths.txt" 2>/dev/null || echo 0)"
fi

# ============================================================
# Phase 5: phân tích JavaScript.
# ============================================================
echo ""
log_info "Phase 5: JavaScript Analysis"

if [ -s "$RECON_DIR/urls/js_files.txt" ]; then
    log_step "Extracting endpoints from JS files (top 50)..."
    mkdir -p "$RECON_DIR/js"

    head -50 "$RECON_DIR/urls/js_files.txt" | while IFS= read -r js_url; do
        curl -s --max-time 10 ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} "$js_url" 2>/dev/null | \
            sed -nE 's/.*["'"'"']([a-zA-Z0-9_/.-]*(\/[a-zA-Z0-9_/.-]+)+)["'"'"'].*/\1/p' \
            >> "$RECON_DIR/js/endpoints_raw.txt" 2>/dev/null || true
    done

    if [ -f "$RECON_DIR/js/endpoints_raw.txt" ]; then
        sort -u "$RECON_DIR/js/endpoints_raw.txt" > "$RECON_DIR/js/endpoints.txt"
        log_done "JS endpoints: $(wc -l < "$RECON_DIR/js/endpoints.txt" 2>/dev/null || echo 0)"

        # Trích chuỗi có thể là secret từ JS, cần kiểm tra dữ liệu thật/giả.
        head -50 "$RECON_DIR/urls/js_files.txt" | while IFS= read -r js_url; do
            curl -s --max-time 10 ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} "$js_url" 2>/dev/null | \
                grep -oiE '(api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret|password|secret[_-]?key)["\s]*[:=]["\s]*[a-zA-Z0-9_\-]{8,}' \
                >> "$RECON_DIR/js/potential_secrets.txt" 2>/dev/null || true
        done
        if [ -s "$RECON_DIR/js/potential_secrets.txt" ]; then
            sort -u "$RECON_DIR/js/potential_secrets.txt" -o "$RECON_DIR/js/potential_secrets.txt"
            log_warn "Potential secrets found in JS: $(wc -l < "$RECON_DIR/js/potential_secrets.txt")"
        fi
    fi
else
    log_warn "No JS files found — skipping JS analysis"
fi

# ============================================================
# Phase 6: thử đường dẫn bằng wordlist.
# ============================================================
echo ""
log_info "Phase 6: Directory Fuzzing"

WORDLIST_DIR="$BASE_DIR/wordlists"
LEGACY_WORDLIST_DIR="$BASE_DIR/tools/wordlists"

if command -v ffuf &>/dev/null && [ -s "$RECON_DIR/live/urls.txt" ]; then
    # Chọn wordlist.
    WORDLIST=""
    if [ -f "$WORDLIST_DIR/common.txt" ]; then
        WORDLIST="$WORDLIST_DIR/common.txt"
    elif [ -f "$LEGACY_WORDLIST_DIR/common.txt" ]; then
        WORDLIST="$LEGACY_WORDLIST_DIR/common.txt"
    elif [ -f "$WORDLIST_DIR/raft-medium-dirs.txt" ]; then
        WORDLIST="$WORDLIST_DIR/raft-medium-dirs.txt"
    elif [ -f "$LEGACY_WORDLIST_DIR/raft-medium-dirs.txt" ]; then
        WORDLIST="$LEGACY_WORDLIST_DIR/raft-medium-dirs.txt"
    elif [ -f /usr/share/wordlists/dirb/common.txt ]; then
        WORDLIST="/usr/share/wordlists/dirb/common.txt"
    fi

    if [ -n "$WORDLIST" ]; then
        # Thử trên năm host sống đầu tiên theo danh sách.
        FUZZ_COUNT=0
        MAX_FUZZ=$([ "$QUICK_MODE" = "--quick" ] && echo 2 || echo 5)

        while IFS= read -r url && [ "$FUZZ_COUNT" -lt "$MAX_FUZZ" ]; do
            domain=$(echo "$url" | sed 's|https\?://||;s|[/:].*||')
            log_step "Fuzzing: $url"
            ffuf -u "${url}/FUZZ" \
                -w "$WORDLIST" \
                -mc 200,301,302,403,405 \
                -t "$THREADS" \
                -rate "$RATE_LIMIT" \
                -sf \
                -timeout 10 \
                ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} \
                -o "$RECON_DIR/dirs/ffuf_${domain}.json" \
                -of json 2>/dev/null || true
            ((FUZZ_COUNT++))
        done < "$RECON_DIR/live/urls.txt"

        log_done "Directory fuzzing complete ($FUZZ_COUNT hosts)"
    else
        log_warn "No wordlist found — run: python3 tools/hunt.py --setup-wordlists"
    fi
else
    if ! command -v ffuf &>/dev/null; then
        warn_missing ffuf "directory fuzzing"
    else
        log_warn "No live hosts — skipping directory fuzzing"
    fi
fi

# ============================================================
# Phase 6.5: kiểm tra file cấu hình bị lộ.
# ============================================================
echo ""
log_info "Phase 6.5: Config File Exposure Check"

if [ -s "$RECON_DIR/live/urls.txt" ]; then
    log_step "Checking for exposed config files (env.js, app_env.js, .env, etc.)..."
    CONFIG_PATHS=(
        "/env.js"
        "/app_env.js"
        "/config.js"
        "/settings.js"
        "/.env"
        "/.env.local"
        "/.env.production"
        "/.env.development"
        "/config/env.js"
        "/static/env.js"
        "/assets/env.js"
    )

    mkdir -p "$RECON_DIR/exposure"
    : > "$RECON_DIR/exposure/config_files.txt"

    while IFS= read -r base_url; do
        for path in "${CONFIG_PATHS[@]}"; do
            STATUS=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} "${base_url}${path}" 2>/dev/null || echo "000")
            if [ "$STATUS" = "200" ]; then
                CONTENT_TYPE=$(curl -sI --max-time 5 ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} "${base_url}${path}" 2>/dev/null | grep -i content-type | head -1)
                # Chỉ ghi tín hiệu khi trả JS/JSON/text thay vì trang HTML lỗi; vẫn cần xem nội dung.
                if echo "$CONTENT_TYPE" | grep -qiE '(javascript|json|text/plain)'; then
                    echo "[EXPOSED] ${base_url}${path}" >> "$RECON_DIR/exposure/config_files.txt"
                    log_vuln "Config exposed: ${base_url}${path}"
                fi
            fi
        done
    done < <(head -30 "$RECON_DIR/live/urls.txt")

    CONFIG_COUNT=$(wc -l < "$RECON_DIR/exposure/config_files.txt" 2>/dev/null | tr -d ' ')
    [ "$CONFIG_COUNT" -gt 0 ] && log_warn "Exposed config files: $CONFIG_COUNT" || log_done "Config files: clean"
else
    log_warn "No live hosts — skipping config check"
fi

# ============================================================
# Phase 7: tìm tham số.
# ============================================================
echo ""
log_info "Phase 7: Parameter Discovery"

if [ -s "$RECON_DIR/urls/with_params.txt" ]; then
    log_step "Extracting parameters from collected URLs..."

    # Trích tên tham số theo cách tương thích macOS, không grep -P.
    sed -nE 's/.*[?&]([^=&]+)=.*/\1/p' "$RECON_DIR/urls/with_params.txt" 2>/dev/null \
        | sort | uniq -c | sort -rn > "$RECON_DIR/params/param_frequency.txt" 2>/dev/null || true

    # Lấy tên tham số duy nhất.
    awk '{print $2}' "$RECON_DIR/params/param_frequency.txt" > "$RECON_DIR/params/unique_params.txt" 2>/dev/null || true
    log_done "Unique parameters: $(wc -l < "$RECON_DIR/params/unique_params.txt" 2>/dev/null || echo 0)"

    # Đánh dấu tham số đáng xem làm điểm thử injection.
    grep -iE '(url|redirect|next|return|callback|dest|file|path|page|template|include|src|ref|uri|link|target|goto|out|view|dir|show|site|domain|rurl|return_to|continue|window|data|reference|to|img|load|doc|download)' \
        "$RECON_DIR/params/unique_params.txt" > "$RECON_DIR/params/interesting_params.txt" 2>/dev/null || true

    if [ -s "$RECON_DIR/params/interesting_params.txt" ]; then
        log_warn "Interesting params (potential vulns): $(wc -l < "$RECON_DIR/params/interesting_params.txt")"
        echo "      Params: $(head -5 "$RECON_DIR/params/interesting_params.txt" | tr '\n' ', ')"
    fi
else
    log_warn "No parameterized URLs found — skipping"
fi

# ============================================================
# Phase 8: scan workflow CI/CD, thử suy tổ chức GitHub.
# ============================================================
log_info "Phase 8: CI/CD Workflow Scan"

GITHUB_ORGS=""
CICD_SCANNER="$(dirname "$0")/cicd_scanner.sh"

# Trích mẫu github.com/<org> từ dữ liệu recon.
for f in "$RECON_DIR/live/httpx_full.txt" "$RECON_DIR/js/endpoints.txt" "$RECON_DIR/urls/all.txt"; do
    if [ -f "$f" ]; then
        GITHUB_ORGS="$GITHUB_ORGS $(grep -oE 'github\.com/[a-zA-Z0-9_-]+' "$f" 2>/dev/null | sed 's#.*github\.com/##' || true)"
    fi
done

# Loại trùng và giới hạn năm mục.
GITHUB_ORGS=$(echo "$GITHUB_ORGS" | tr ' ' '\n' | grep -v '^$' | sort -u | head -5)

if [ -n "$GITHUB_ORGS" ] && [ -x "$CICD_SCANNER" ] && command -v sisakulint &>/dev/null; then
    for ORG in $GITHUB_ORGS; do
        log_info "CI/CD scan: org:$ORG"
        bash "$CICD_SCANNER" "org:$ORG" --output-dir "$RECON_DIR/cicd/$ORG/" || true
    done
else
    if [ -z "$GITHUB_ORGS" ]; then
        log_warn "GitHub org not detected — CI/CD scan skipped"
    elif ! command -v sisakulint &>/dev/null; then
        log_warn "sisakulint not installed — CI/CD scan skipped"
    fi
fi

# ============================================================
# Phase 9: nuclei tùy chọn, chỉ chạy khi có binary.
# ============================================================
echo ""
log_info "Phase 9: Nuclei Vulnerability Sweep"

if command -v nuclei &>/dev/null && [ -s "$RECON_DIR/live/urls.txt" ]; then
    NUCLEI_OUT="$RECON_DIR/nuclei"
    mkdir -p "$NUCLEI_OUT"
    NUC_LIMIT=$([ "$QUICK_MODE" = "--quick" ] && echo 50 || echo 200)
    NUC_SEV=$([ "$QUICK_MODE" = "--quick" ] && echo "high,critical" || echo "medium,high,critical")
    NUC_TIMEOUT=$([ "$QUICK_MODE" = "--quick" ] && echo 600 || echo 1800)

    head -"$NUC_LIMIT" "$RECON_DIR/live/urls.txt" > "$NUCLEI_OUT/targets.txt"
    log_step "nuclei on $(wc -l < "$NUCLEI_OUT/targets.txt" | tr -d ' ') hosts (severity=$NUC_SEV, timeout=${NUC_TIMEOUT}s)..."

    NUC_RL="${NUC_RATE_LIMIT:-300}"
    NUC_C="${NUC_CONCURRENCY:-50}"
    NUC_BS="${NUC_BULK_SIZE:-50}"

    timeout "$NUC_TIMEOUT" nuclei \
        -l "$NUCLEI_OUT/targets.txt" \
        -severity "$NUC_SEV" \
        -rl "$NUC_RL" \
        -c "$NUC_C" \
        -bs "$NUC_BS" \
        -silent \
        -stats \
        ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} \
        -jsonl \
        -o "$NUCLEI_OUT/findings.jsonl" 2>/dev/null || true

    if [ -s "$NUCLEI_OUT/findings.jsonl" ]; then
        # Chia nhóm severity để người dùng rà soát.
        for sev in critical high medium low info; do
            grep -F "\"severity\":\"$sev\"" "$NUCLEI_OUT/findings.jsonl" \
                > "$NUCLEI_OUT/${sev}.jsonl" 2>/dev/null || true
            n=$(wc -l < "$NUCLEI_OUT/${sev}.jsonl" 2>/dev/null | tr -d ' ')
            [ "$n" -gt 0 ] && log_done "nuclei $sev: $n"
        done
    else
        log_done "nuclei: no findings"
    fi
else
    [ -z "$(command -v nuclei)" ] && warn_missing nuclei "template scan"
fi

# ============================================================
# Phase 10: kiểm nhanh dấu hiệu takeover qua CNAME fingerprint.
# ============================================================
echo ""
log_info "Phase 10: Subdomain Takeover Quick-Check"

if command -v dig &>/dev/null && [ -s "$RECON_DIR/subdomains/all.txt" ]; then
    TAKEOVER_OUT="$RECON_DIR/takeover_candidates.txt"
    : > "$TAKEOVER_OUT"
    SUB_LIMIT=$([ "$QUICK_MODE" = "--quick" ] && echo 100 || echo 500)

    log_step "Resolving CNAMEs for top $SUB_LIMIT subdomains..."
    head -"$SUB_LIMIT" "$RECON_DIR/subdomains/all.txt" | while IFS= read -r host; do
        [ -z "$host" ] && continue
        cname=$(dig +short "$host" CNAME 2>/dev/null | head -1)
        [ -z "$cname" ] && continue
        # So hậu tố CNAME của dịch vụ thường gặp; cần xác minh khả năng claim, không chỉ khớp tên.
        case "$cname" in
            *github.io.*|*herokuapp.com.*|*herokussl.com.*|\
            *s3.amazonaws.com.*|*s3-website*.amazonaws.com.*|\
            *azurewebsites.net.*|*cloudapp.net.*|*trafficmanager.net.*|\
            *shopify.com.*|*myshopify.com.*|\
            *wordpress.com.*|*ghost.io.*|*tumblr.com.*|\
            *pantheonsite.io.*|*surge.sh.*|*netlify.app.*|*vercel.app.*|\
            *zendesk.com.*|*helpjuice.com.*|*helpscout.net.*|*statuspage.io.*|\
            *fastly.net.*|*readme.io.*|*intercom.help.*)
                echo "$host  CNAME→ $cname" >> "$TAKEOVER_OUT" ;;
        esac
    done

    n=$(wc -l < "$TAKEOVER_OUT" | tr -d ' ')
    if [ "$n" -gt 0 ]; then
        log_warn "$n potential takeover candidate(s) — review $TAKEOVER_OUT"
        log_warn "Confirm with: ./tools/takeover_scanner.sh --recon $RECON_DIR"
    else
        log_done "Takeover quick-check: clean"
    fi
fi

# ============================================================
# Tổng kết.
# ============================================================
echo ""
echo "============================================="
echo "  Recon Summary — $TARGET"
echo "  Completed: $(date)"
echo "============================================="
echo ""
echo "  Subdomains:        $(wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/live/urls.txt" ] && \
echo "  Live hosts:        $(wc -l < "$RECON_DIR/live/urls.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/ports/open_ports.txt" ] && \
echo "  Open ports:        $(wc -l < "$RECON_DIR/ports/open_ports.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/urls/all.txt" ] && \
echo "  URLs collected:    $(wc -l < "$RECON_DIR/urls/all.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/urls/with_params.txt" ] && \
echo "  Parameterized:     $(wc -l < "$RECON_DIR/urls/with_params.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/urls/api_endpoints.txt" ] && \
echo "  API endpoints:     $(wc -l < "$RECON_DIR/urls/api_endpoints.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/js/endpoints.txt" ] && \
echo "  JS endpoints:      $(wc -l < "$RECON_DIR/js/endpoints.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/params/unique_params.txt" ] && \
echo "  Unique params:     $(wc -l < "$RECON_DIR/params/unique_params.txt" 2>/dev/null || echo 0)"

[ -d "$RECON_DIR/cicd" ] && \
echo "  CI/CD findings:   $(find "$RECON_DIR/cicd" -name 'scan_results.txt' -exec grep -cF '.github/workflows/' {} + 2>/dev/null | awk -F: '{s+=$NF} END {print s+0}')"

[ -f "$RECON_DIR/nuclei/findings.jsonl" ] && \
echo "  Nuclei hits:       $(wc -l < "$RECON_DIR/nuclei/findings.jsonl" | tr -d ' ')"
[ -f "$RECON_DIR/takeover_candidates.txt" ] && \
echo "  Takeover candidates: $(wc -l < "$RECON_DIR/takeover_candidates.txt" | tr -d ' ')"

echo ""
echo "  Results: $RECON_DIR/"
echo "============================================="
echo ""
echo "  Next:"
echo "    ./tools/vuln_scanner.sh $RECON_DIR        # active vuln probes"
echo "    ./tools/takeover_scanner.sh --recon $RECON_DIR   # confirm CNAME takeovers"
echo "    ./tools/secrets_hunter.sh --js-bundle $RECON_DIR  # leaked-cred sweep"
echo "============================================="
