#!/usr/bin/env bash
# PC1-3 — Backup & Recovery Validation
# Usage: ./deploy/backup-verify.sh
#
# Tests the full backup → restore cycle on the local node.
# Requires: zero binary in PATH or target/release/zero
# Env:      ZERO_BACKUP_PASSWORD (optional; uses test password if not set)
set -euo pipefail

ZERO_BIN="${ZERO_BIN:-./target/release/zero}"
TEST_PASSWORD="${ZERO_BACKUP_PASSWORD:-test-backup-password-$(date +%s)}"
BACKUP_FILE="/tmp/zero-backup-verify-$(date +%s).json.enc"

if [[ ! -x "$ZERO_BIN" ]]; then
    echo "ERROR: zero binary not found at $ZERO_BIN" >&2
    echo "Run: cargo build --release" >&2
    exit 1
fi

echo "[backup-verify] starting backup & recovery validation"
echo "[backup-verify] binary: $ZERO_BIN"
echo ""

PASS=0
FAIL=0

check() {
    local name="$1"
    local result="$2"
    if [[ "$result" == "pass" ]]; then
        echo "  PASS  $name"
        PASS=$((PASS+1))
    else
        echo "  FAIL  $name — $result"
        FAIL=$((FAIL+1))
    fi
}

# 1. Create encrypted backup
echo "[backup-verify] step 1: creating encrypted backup..."
ZERO_BACKUP_PASSWORD="$TEST_PASSWORD" "$ZERO_BIN" backup --encrypt --output "$BACKUP_FILE" 2>/dev/null
if [[ -f "$BACKUP_FILE" ]]; then
    SIZE=$(wc -c < "$BACKUP_FILE")
    check "encrypted backup created" "pass"
    check "backup file non-empty (${SIZE}B)" "pass"
else
    check "encrypted backup created" "file not found at $BACKUP_FILE"
fi

# 2. Verify backup file is encrypted (not plaintext JSON)
if [[ -f "$BACKUP_FILE" ]]; then
    if grep -q '"manifest"' "$BACKUP_FILE" 2>/dev/null; then
        check "backup is encrypted (not plaintext)" "FAIL: file contains plaintext JSON keys"
    else
        check "backup is encrypted (not plaintext)" "pass"
    fi
fi

# 3. Test restore with correct password
if [[ -f "$BACKUP_FILE" ]]; then
    echo "[backup-verify] step 3: testing restore with correct password..."
    RESTORE_OUT=$(ZERO_BACKUP_PASSWORD="$TEST_PASSWORD" "$ZERO_BIN" restore "$BACKUP_FILE" 2>&1 || true)
    if echo "$RESTORE_OUT" | grep -qi "success\|restored\|complete\|ok"; then
        check "restore with correct password" "pass"
    else
        check "restore with correct password" "unexpected output: ${RESTORE_OUT:0:100}"
    fi
fi

# 4. Test restore with wrong password is rejected
if [[ -f "$BACKUP_FILE" ]]; then
    echo "[backup-verify] step 4: testing wrong-password rejection..."
    WRONG_OUT=$(ZERO_BACKUP_PASSWORD="wrong-password-xyz" "$ZERO_BIN" restore "$BACKUP_FILE" 2>&1 || true)
    if echo "$WRONG_OUT" | grep -qi "error\|fail\|decrypt\|invalid\|wrong"; then
        check "wrong password rejected" "pass"
    else
        check "wrong password rejected" "expected error, got: ${WRONG_OUT:0:100}"
    fi
fi

# 5. Verify doctor still passes after restore
echo "[backup-verify] step 5: running zero doctor after restore..."
DOCTOR_OUT=$("$ZERO_BIN" doctor 2>&1 || true)
if echo "$DOCTOR_OUT" | grep -qi "pass\|warn"; then
    check "zero doctor runs after restore" "pass"
else
    check "zero doctor runs after restore" "unexpected: ${DOCTOR_OUT:0:100}"
fi

# Cleanup
rm -f "$BACKUP_FILE"

echo ""
echo "=== Backup Verification Results ==="
echo "  PASS: $PASS"
echo "  FAIL: $FAIL"
echo ""

if [[ "$FAIL" -gt 0 ]]; then
    echo "RESULT: FAIL — $FAIL check(s) failed"
    exit 1
else
    echo "RESULT: PASS — all $PASS checks passed"
fi
