#!/bin/bash
# =============================================================================
# Tạo wordlist ứng viên từ từ vựng công khai trên website công ty.
#
# Pipeline: cewler crawl → loại trùng/lọc → hashcat tạo biến thể → danh sách xếp đầu ra.
#
# Không dùng pydictor trực tiếp ở đây vì nó phù hợp hơn với đầu vào OSINT
# như tên/ngày sinh/mã dự án. Chỉ có từ website thì trùng nhiều
# với rule hashcat; ghi chú PR #3 trong nguồn là kế hoạch lịch sử nối pydictor vào OSINT.
#
# Cách dùng:
# tools/wordlist_engine.sh <target>
# Ví dụ: tools/wordlist_engine.sh <target> --depth 3 --mode aggressive
# Ví dụ: tools/wordlist_engine.sh <target> --filter loose để giữ từ thô nhiều nhiễu hơn.
#
# Các mode theo bộ rule:
# minimal: top10_2025.rule, khoảng mười rule theo nguồn, ít biến thể nhất.
# balanced: best66.rule, khoảng 66 rule, mặc định.
# aggressive: OneRuleToRuleThemAll, khoảng 52 nghìn rule, dành cho dò hash ngoại tuyến, không spray trực tuyến.
#
# Bộ lọc bước 2, strict là mặc định:
# strict chỉ chữ/số, tối đa 14 ký tự, bỏ token hỗn hợp trông ngẫu nhiên từ 10 ký tự.
# Giảm nhiễu trên website tài liệu API như Twilio/Stripe, nơi ví dụ token,
# selector CSS và slug URL dễ bị thu nhầm thành từ có ích.
# loose chỉ xét độ dài và ASCII in được, giữ nhiều đầu ra cewler hơn
# sau khi bỏ rác rõ ràng.
# =============================================================================

set -euo pipefail

DEPTH=2
MIN_LEN=5
MAX_LEN=14
MODE="balanced"
FILTER="strict"
RATE=5
USER_AGENT="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Bug-Bounty-Research"
TARGET=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --depth)   DEPTH="$2"; shift 2 ;;
        --min-len) MIN_LEN="$2"; shift 2 ;;
        --max-len) MAX_LEN="$2"; shift 2 ;;
        --mode)    MODE="$2"; shift 2 ;;
        --filter)  FILTER="$2"; shift 2 ;;
        --rate)    RATE="$2"; shift 2 ;;
        -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) echo "Unknown flag: $1" >&2; exit 1 ;;
        *) [ -z "$TARGET" ] && TARGET="$1" || { echo "Unexpected arg: $1" >&2; exit 1; }; shift ;;
    esac
done

if [ -z "$TARGET" ]; then
    echo "Usage: $0 <target> [--depth N] [--mode minimal|balanced|aggressive] [--filter strict|loose]" >&2
    exit 1
fi

if [ "$FILTER" != "strict" ] && [ "$FILTER" != "loose" ]; then
    echo "Unknown filter: $FILTER (use: strict|loose)" >&2
    exit 1
fi

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; NC='\033[0m'
log_ok()   { echo -e "${GREEN}[+]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[!]${NC} $1"; }
log_err()  { echo -e "${RED}[-]${NC} $1"; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

_have() { command -v "$1" >/dev/null 2>&1; }

# Kiểm tra dependency.
MISSING=()
_have cewler  || MISSING+=("cewler")
_have hashcat || MISSING+=("hashcat")
if [ ${#MISSING[@]} -gt 0 ]; then
    log_err "Missing tools: ${MISSING[*]}"
    log_err "Install: ./install_tools.sh --with-credential-attack"
    exit 1
fi

# Tìm thư mục rule hashcat, có xét bố trí Homebrew.
HASHCAT_PREFIX="$(brew --prefix hashcat 2>/dev/null || true)"
HASHCAT_RULES_DIR="${HASHCAT_PREFIX}/share/doc/hashcat/rules"
EXT_DIR="${HOME}/.local/share/bug-bounty/credential-attack"

case "$MODE" in
    minimal)    RULE_FILE="$HASHCAT_RULES_DIR/top10_2025.rule" ;;
    balanced)   RULE_FILE="$HASHCAT_RULES_DIR/best66.rule" ;;
    aggressive) RULE_FILE="$EXT_DIR/rules/OneRuleToRuleThemAll.rule" ;;
    *) log_err "Unknown mode: $MODE (use: minimal|balanced|aggressive)"; exit 1 ;;
esac

if [ ! -f "$RULE_FILE" ]; then
    log_err "Rule file not found: $RULE_FILE"
    log_err "Check: ls $HASHCAT_RULES_DIR  (and $EXT_DIR/rules for aggressive mode)"
    exit 1
fi

# Kết quả theo quy ước recon/<target>/ hiện có.
OUT_DIR="recon/${TARGET}/wordlists"
mkdir -p "$OUT_DIR"
RAW="$OUT_DIR/from-website.txt"
CLEAN="$OUT_DIR/cleaned.txt"
RANKED="$OUT_DIR/ranked.txt"

echo ""
echo "============================================="
echo "  Wordlist Engine — $TARGET ($MODE mode)"
echo "============================================="

# Bước 1: cewler crawl.
log_ok "Step 1/3: crawling https://${TARGET}"
echo "    depth=$DEPTH min-len=$MIN_LEN rate=${RATE}/s"
echo "    output -> $RAW"
if ! cewler "https://${TARGET}" \
        -d "$DEPTH" \
        -m "$MIN_LEN" \
        -l \
        -r "$RATE" \
        -u "$USER_AGENT" \
        -o "$RAW"; then
    log_warn "cewler exited non-zero (target may have partial content or anti-bot)"
fi

if [ ! -s "$RAW" ]; then
    log_err "cewler produced no output. Check target reachability, JS-heavy SPA, or WAF block."
    exit 1
fi
RAW_COUNT=$(wc -l < "$RAW" | tr -d ' ')
log_ok "Crawled $RAW_COUNT raw words"

# Bước 2: loại trùng và làm sạch.
log_ok "Step 2/3: dedup + filter ($FILTER mode, $MIN_LEN-$MAX_LEN chars)"
if [ "$FILTER" = "strict" ]; then
    # Giữ từ bắt đầu bằng chữ, chỉ chữ/số và không giống token hỗn hợp dài ngẫu nhiên theo heuristic.
    # Bỏ mã màu hex, CSS selector, snake_case, URL slug, ví dụ API key thô và chuỗi toàn số.
    awk -v min="$MIN_LEN" -v max="$MAX_LEN" '
        length($0) >= min && length($0) <= max \
        && /^[a-z][a-z0-9]*$/ \
        && !(length($0) >= 10 && /[0-9]/ && /[a-z]/)
    ' "$RAW" | sort -u > "$CLEAN"
else
    # Loose chỉ lọc độ dài/ký tự in được, nên có thể nhiều nhiễu ở website nặng tài liệu API.
    awk -v min="$MIN_LEN" -v max="$MAX_LEN" \
        'length($0) >= min && length($0) <= max && /^[[:print:]]+$/' \
        "$RAW" | sort -u > "$CLEAN"
fi
CLEAN_COUNT=$(wc -l < "$CLEAN" | tr -d ' ')
log_ok "Cleaned -> $CLEAN_COUNT unique words"

if [ "$CLEAN_COUNT" -lt 5 ]; then
    log_warn "Very few words after cleaning. Consider --min-len $((MIN_LEN - 1)) or --depth $((DEPTH + 1))"
fi

# Bước 3: hashcat áp rule tạo biến thể.
log_ok "Step 3/3: applying rules ($(basename "$RULE_FILE"))"
echo "    output -> $RANKED"
hashcat --stdout "$CLEAN" -r "$RULE_FILE" 2>/dev/null \
    | awk -v min="$MIN_LEN" -v max="$MAX_LEN" \
        'length($0) >= min && length($0) <= max' \
    | sort -u > "$RANKED"

RANKED_COUNT=$(wc -l < "$RANKED" | tr -d ' ')
log_ok "Final wordlist: $RANKED_COUNT candidates"

# Tổng kết. Ứng viên suy từ website không chứng minh đó là mật khẩu thật của bất kỳ ai.
echo ""
echo "============================================="
echo "  Summary"
echo "============================================="
printf "  %-12s %s\n" "Target:" "$TARGET"
printf "  %-12s %s (%s)\n" "Mode:" "$MODE" "$(basename "$RULE_FILE")"
printf "  %-12s %d words   %s\n" "Raw:" "$RAW_COUNT" "$RAW"
printf "  %-12s %d words   %s\n" "Cleaned:" "$CLEAN_COUNT" "$CLEAN"
printf "  %-12s %d candidates   %s\n" "Ranked:" "$RANKED_COUNT" "$RANKED"
echo ""
echo "  Next steps:"
echo "    - PR #4 will filter via HIBP k-anonymity (rank by leak prevalence)"
echo "    - Feed straight to spray (after PR #5):"
echo "        trevorspray --passes $RANKED -u <login-url> --delay 1800"
echo "============================================="
