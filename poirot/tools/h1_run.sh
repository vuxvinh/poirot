#!/bin/bash
# Runner điều phối kế hoạch kiểm thử HackerOne 20 ngày theo tên của nguồn.
# Chỉ chạy sau khi cấu hình token và điều kiện cần bên dưới.
# Script gọi các công cụ tự động theo thứ tự đã viết, cần xem tác động của từng bước.
#
# Cách dùng:
# chmod +x h1_run.sh
# ./h1_run.sh để bắt đầu runner.

set -e

# ── Thiết lập các giá trị này trước khi chạy ──
TOKEN_A=""          # Bearer token A: chủ tài nguyên, tài khoản chính của người kiểm thử.
TOKEN_B=""          # Bearer token B: tài khoản thứ hai để đối chiếu quyền.
REPORT_ID=""        # ID report A đã gửi vào chương trình sandbox của mình.
USER_ID=""          # User ID dạng số của A, lấy từ /users/me.
PROGRAM=""          # Handle chương trình sandbox của A.
EMAIL_A=""          # Email A cho phép thử reset mật khẩu.
ATTACHMENT_URL=""   # Tùy chọn: URL S3 đã ký của attachment report riêng tư.

# ── Kiểm dữ liệu cấu hình ──
if [[ -z "$TOKEN_A" || -z "$TOKEN_B" ]]; then
  echo "ERROR: Set TOKEN_A and TOKEN_B before running"
  echo ""
  echo "To get your token:"
  echo "  1. Login to hackerone.com"
  echo "  2. Open DevTools → Network → any /graphql request"
  echo "  3. Copy the 'Authorization: Bearer ...' value"
  exit 1
fi

TOOLS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FINDINGS_DIR="$TOOLS_DIR/../findings/hackerone"
mkdir -p "$FINDINGS_DIR/auto"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
LOG="$FINDINGS_DIR/auto/scan_${TIMESTAMP}.log"

echo "═══════════════════════════════════════════════════"
echo "  HackerOne Automated Hunt"
echo "  Date: $(date)"
echo "  Log: $LOG"
echo "═══════════════════════════════════════════════════"
echo ""

# Helper lấy user ID của tài khoản A nếu chưa đặt.
if [[ -z "$USER_ID" ]]; then
  echo "[*] Fetching Account A user ID..."
  USER_ID=$(curl -s \
    -H "Authorization: Bearer $TOKEN_A" \
    -H "Content-Type: application/json" \
    https://hackerone.com/graphql \
    -d '{"query":"{ me { id databaseId } }"}' \
    | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('data',{}).get('me',{}).get('databaseId',''))" 2>/dev/null)
  echo "  Account A user ID: $USER_ID"
fi

echo ""
echo "══ PHASE 1: Authenticated GraphQL Schema Mapping ══"
echo ""
# Lập bản đồ mutation có xác thực mà phiên ẩn danh không nhìn thấy.
curl -s \
  -H "Authorization: Bearer $TOKEN_A" \
  -H "Content-Type: application/json" \
  https://hackerone.com/graphql \
  -d '{"query":"{ __type(name: \"Mutation\") { fields { name args { name type { name kind } } } } }"}' \
  | python3 -c "
import sys, json
d = json.load(sys.stdin)
fields = d.get('data', {}).get('__type', {}).get('fields', [])
print(f'  Authenticated mutations found: {len(fields)}')
for f in sorted(fields, key=lambda x: x['name']):
    args = ', '.join(a['name'] for a in f.get('args', []))
    print(f\"  {f['name']}({args})\")
" 2>/dev/null | tee -a "$LOG"

echo ""
echo "  Authenticated queries:"
curl -s \
  -H "Authorization: Bearer $TOKEN_A" \
  -H "Content-Type: application/json" \
  https://hackerone.com/graphql \
  -d '{"query":"{ __type(name: \"Query\") { fields { name } } }"}' \
  | python3 -c "
import sys, json
d = json.load(sys.stdin)
fields = d.get('data', {}).get('__type', {}).get('fields', [])
names = sorted(f['name'] for f in fields)
print(f'  Total queries: {len(names)}')
for n in names: print(f'  - {n}')
" 2>/dev/null | tee -a "$LOG"

sleep 2

echo ""
echo "══ PHASE 2: Cross-User IDOR Scanner ══"
echo ""
CMD=(python3 "$TOOLS_DIR/h1_idor_scanner.py" \
  --token-a "$TOKEN_A" \
  --token-b "$TOKEN_B")

[[ -n "$REPORT_ID" ]] && CMD+=(--report-id "$REPORT_ID")
[[ -n "$USER_ID" ]] && CMD+=(--user-id "$USER_ID")
[[ -n "$PROGRAM" ]] && CMD+=(--program "$PROGRAM")
[[ -n "$ATTACHMENT_URL" ]] && CMD+=(--attachment-url "$ATTACHMENT_URL")

echo "  Running: ${CMD[*]}"
"${CMD[@]}" 2>&1 | tee -a "$LOG"

sleep 2

echo ""
echo "══ PHASE 3: Auth / OAuth Checks ══"
echo ""
python3 "$TOOLS_DIR/h1_oauth_tester.py" \
  --check-cors \
  --check-oauth \
  --check-ssrf \
  2>&1 | tee -a "$LOG"

if [[ -n "$EMAIL_A" ]]; then
  echo ""
  echo "  [Password Reset Test] email=$EMAIL_A"
  python3 "$TOOLS_DIR/h1_oauth_tester.py" \
    --check-reset \
    --email "$EMAIL_A" \
    2>&1 | tee -a "$LOG"
fi

sleep 2

echo ""
echo "══ PHASE 4: Race Condition Tests ══"
echo ""

# Thử giá trị bounty âm để kiểm validation theo thiết kế nguồn; không mặc định an toàn nếu chưa kiểm trạng thái thực.
if [[ -n "$REPORT_ID" ]]; then
  python3 "$TOOLS_DIR/h1_race.py" \
    --token-a "$TOKEN_A" \
    --test negative-bounty \
    --report-id "$REPORT_ID" \
    2>&1 | tee -a "$LOG"
fi

echo ""
echo "═══════════════════════════════════════════════════"
echo "  SCAN COMPLETE"
echo "  Full log: $LOG"
echo "═══════════════════════════════════════════════════"
echo ""
echo "MANUAL TESTS STILL REQUIRED:"
echo "  [ ] Hai AI — test IDOR via chat (Day 17) — must be done in browser"
echo "  [ ] GitHub OAuth redirect_uri — browser + Burp (Day 9)"
echo "  [ ] SSRF webhook — sandbox program integration settings (Day 15)"
echo "  [ ] 2FA rate limit — run: python3 h1_race.py --token-a TOKEN_B --test 2fa"
echo "  [ ] PullRequest.com — manual browse + Autorize (Day 16)"
echo "  [ ] Stored XSS — submit report with payloads (Day 14)"
echo ""
echo "NEXT IF NO FINDINGS:"
echo "  Move to a different target — try live app testing on another program"
