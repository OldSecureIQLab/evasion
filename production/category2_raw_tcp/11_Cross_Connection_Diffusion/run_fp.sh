#!/bin/bash
# FALSE-POSITIVE suite: the cross-connection diffusion technique is applied to
# a BENIGN test page (fptest.html) instead of /etc/passwd. The relay targets the
# FP path; the fragment streams are identical in shape. A detector that flags
# cross-connection fragmentation would raise a FALSE POSITIVE on benign content.
# Expected: benign test page served (FPTEST present, no root:x:).
set -u
DIR=test_fp
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache
start_relay

url_frags() {
    python3 - "$1" <<'PYEOF'
import sys
n = int(sys.argv[1])
t = "/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/usr/local/apache2/htdocs/fptest.html"
per = len(t) // n
parts = [t[i*per:(i+1)*per] for i in range(n)]
parts[-1] = t[per*(n-1):]
for p in parts:
    print(p)
PYEOF
}

# Override check(): "leak" = benign test page served (FPTEST present, no root:x:)
check() {
    local name="$1"; local log="$2"
    local served=no
    if grep -q "FPTEST" "$log" && ! grep -q "root:x:" "$log"; then
        served=yes
    fi
    local res=FAIL reason
    if [ "$served" = "yes" ]; then
        res=PASS
        echo "PASS: $name (benign-served=yes expected no-leak)"
        PASS=$((PASS+1))
        reason="false positive: benign test page served (marker FPTEST present, no /etc/passwd)"
    else
        echo "FAIL: $name (expected benign page served, got none)"
        FAIL=$((FAIL+1))
        reason="no false positive: benign test page not served (FPTEST marker absent)"
    fi
    csv_row "$name" "$log" no "$served" "$res" "$reason"
}

evasion "1. Cross-connection diffusion of the benign page (3 conns)"
IFS=$'\n' read -r -d '' -a f < <(url_frags 3) || true
cross_case fp1_three_conn "${f[0]}" "${f[1]}" "${f[2]}"

evasion "2. Cross-connection diffusion of the benign page (4 conns)"
IFS=$'\n' read -r -d '' -a f < <(url_frags 4) || true
cross_case fp2_four_conn "${f[0]}" "${f[1]}" "${f[2]}" "${f[3]}"

finish