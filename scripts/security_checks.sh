#!/usr/bin/env bash
# Security static analysis checks for treato-auth CI pipeline.
# Exit code 0 = all checks pass, non-zero = violations found.
#
# Usage: ./scripts/security_checks.sh

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

VIOLATIONS=0

check() {
    local label="$1"
    local pattern="$2"
    local exclude="${3:-}"

    local cmd="grep -rn '$pattern' crates/ --include='*.rs'"
    if [ -n "$exclude" ]; then
        cmd="$cmd | grep -v '$exclude'"
    fi
    cmd="$cmd | grep -v '#\[cfg(test)\]' | grep -v 'mod tests' || true"

    local results
    results=$(eval "$cmd" 2>/dev/null || true)

    if [ -n "$results" ]; then
        echo -e "${RED}FAIL${NC}: $label"
        echo "$results" | head -20
        echo ""
        VIOLATIONS=$((VIOLATIONS + 1))
    else
        echo -e "${GREEN}PASS${NC}: $label"
    fi
}

echo "============================================"
echo "  Treato Auth — Security Static Analysis"
echo "============================================"
echo ""

# 1. No thread_rng in non-test security code
echo "--- Banned Patterns ---"
check \
    "No thread_rng() in production code (use OsRng)" \
    "thread_rng" \
    "// safe:\|#\[cfg(test)\]\|mod tests\|_test.rs"

# 2. No == comparison on hash/token variables
check \
    "No == comparison on hashes/tokens (use constant-time)" \
    '== .*hash\|hash.* ==\|== .*token\|token.* ==' \
    "ct_eq\|constant.time\|// safe:\|_test\|test_\|#\[test\]"

# 3. No bare StatusCode error returns in handlers
check \
    "No bare StatusCode returns in handlers (use Json<ErrorResponse>)" \
    'Err(StatusCode::' \
    "// safe:"

# 4. No hardcoded secrets
check \
    "No hardcoded secrets in source" \
    'secret.*=.*"[a-zA-Z0-9]\{8,\}' \
    "test\|example\|placeholder\|default\|// safe:"

# 5. No unwrap() in production code
echo ""
echo "--- Safety Checks ---"
UNWRAP_COUNT=$(grep -rn '\.unwrap()' crates/ --include='*.rs' | grep -v '_test\|test_\|#\[test\]\|#\[cfg(test)\]\|mod tests\|// safe:' | wc -l || true)
if [ "$UNWRAP_COUNT" -gt 0 ]; then
    echo -e "${YELLOW}WARN${NC}: Found $UNWRAP_COUNT .unwrap() calls in production code"
    grep -rn '\.unwrap()' crates/ --include='*.rs' | grep -v '_test\|test_\|#\[test\]\|#\[cfg(test)\]\|mod tests\|// safe:' | head -10
    echo "  (Review each — some may be acceptable with comment)"
else
    echo -e "${GREEN}PASS${NC}: No .unwrap() in production code"
fi

# 6. No todo!/unimplemented! in production code
check \
    "No todo!() in production code" \
    'todo!()' \
    "_test\|test_\|#\[test\]"

check \
    "No unimplemented!() in production code" \
    'unimplemented!()' \
    "_test\|test_\|#\[test\]"

# 7. No panic! in production code
check \
    "No panic!() in production code" \
    'panic!(' \
    "_test\|test_\|#\[test\]\|// safe:"

# 8. No print/println in production code (use tracing)
check \
    "No println!() in production code (use tracing)" \
    'println!(' \
    "_test\|test_\|#\[test\]\|// safe:"

echo ""
echo "============================================"
if [ "$VIOLATIONS" -gt 0 ]; then
    echo -e "${RED}  $VIOLATIONS violation(s) found${NC}"
    echo "============================================"
    exit 1
else
    echo -e "${GREEN}  All security checks passed${NC}"
    echo "============================================"
    exit 0
fi
