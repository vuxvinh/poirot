#!/bin/bash
# =============================================================================
# Kiểm thử poirot/tools/cicd_scanner.sh.
# Cách dùng: bash tests/test_cicd_scanner.sh
# =============================================================================

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CICD_SCANNER="$REPO_ROOT/poirot/tools/cicd_scanner.sh"
PASS=0
FAIL=0

pass() { echo "  PASS: $1"; ((PASS++)) || true; }
fail() { echo "  FAIL: $1"; ((FAIL++)) || true; }

echo "============================================="
echo "  cicd_scanner.sh tests"
echo "============================================="

# Test 1: kiểm tra cú pháp shell.
echo ""
echo "[Test 1] bash -n syntax check"
if bash -n "$CICD_SCANNER" 2>/dev/null; then
    pass "No syntax errors"
else
    fail "Syntax errors detected"
fi

# Test 2: --help phải kết thúc với mã 0.
echo ""
echo "[Test 2] --help exits 0"
if bash "$CICD_SCANNER" --help &>/dev/null; then
    pass "--help exits 0"
else
    fail "--help should exit 0"
fi

# Test 3: không truyền đối số phải báo lỗi.
echo ""
echo "[Test 3] No arguments shows error"
OUTPUT=$(bash "$CICD_SCANNER" 2>&1) || true
if echo "$OUTPUT" | grep -q "No target specified"; then
    pass "Shows 'No target specified' error"
else
    fail "Should show 'No target specified' error"
fi

# Test 4: phần hướng dẫn phải nêu định dạng URL.
echo ""
echo "[Test 4] Usage mentions URL format"
HELP_OUTPUT=$(bash "$CICD_SCANNER" --help 2>&1) || true
if echo "$HELP_OUTPUT" | grep -q "github.com"; then
    pass "Help mentions GitHub URL format"
else
    fail "Help should mention GitHub URL format"
fi

# Test 5: xử lý tùy chọn không được hỗ trợ.
echo ""
echo "[Test 5] Unknown option shows error"
OUTPUT=$(bash "$CICD_SCANNER" test/repo --invalid-flag 2>&1) || true
if echo "$OUTPUT" | grep -q "Unknown option"; then
    pass "Shows 'Unknown option' error"
else
    fail "Should show 'Unknown option' error"
fi

# Tổng kết kết quả kiểm thử.
echo ""
echo "============================================="
echo "  Results: $PASS passed, $FAIL failed"
echo "============================================="

[ "$FAIL" -eq 0 ] || exit 1
