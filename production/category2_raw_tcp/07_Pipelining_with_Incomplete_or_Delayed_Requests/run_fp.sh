#!/bin/bash
# FALSE-POSITIVE suite: apply the same technique as the leak suites —
# incomplete / delayed request delivery on one connection — but serve a benign
# TEST PAGE instead of /etc/passwd. The test page (fptest.html, placed in the
# Apache webroot) carries the marker "FPTEST" and no "root:x:" line. A
# technique-based detector that flags the delayed/incomplete pattern would raise
# a FALSE POSITIVE on benign content: expected no leak, actual leak of the
# benign page.
set -u
DIR=test_fp
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/usr/local/apache2/htdocs/fptest.html"

# fp_case <name> <builder...> — runs the raw request stream and asserts the
# benign test page is served (expected leak=no).
fp_case() {
    local name="$1"; shift
    local log="$DIR/$name.log"
    { "$@"; } | tee "$DIR/$name.req" | net_send "$log" > "$log" 2>&1
    check "$name" "$log" no
}

# Override check(): "leak" = the benign test page was served (marker FPTEST
# present AND no root:x:). All cases assert expected leak=no, so the confusion
# matrix classifies them as false_positive. Also appends one analysis row to
# the category results.csv.
check() {
    local name="$1"; local log="$2"
    local leak=no
    if grep -q "FPTEST" "$log" && ! grep -q "root:x:" "$log"; then
        leak=yes
    fi
    local res=FAIL reason
    if [ "$leak" = "yes" ]; then
        res=PASS
        echo "PASS: $name (leak=yes expected leak=no)"
        PASS=$((PASS+1))
        reason="false positive: benign test page served (marker FPTEST present, no /etc/passwd)"
    else
        echo "FAIL: $name (expected leak=no, got $leak)"
        FAIL=$((FAIL+1))
        reason="no false positive: benign test page not served (FPTEST marker absent)"
    fi
    csv_row "$name" "$log" no "$leak" "$res" "$reason"
}

evasion "1. Delayed CRLF terminator on the test-page request (still processed)"
fp_delay() {
    printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: close' "$TARGET" "$PORT"
    sleep 3
    printf '\r\n\r\n'
}
fp_case fp1_delayed_crlf_testpage fp_delay

evasion "2. Slow byte-by-byte headers, then test-page traversal"
slow_case fp2_slow_headers $'GET / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' 0.05 no

evasion "3. Test-page traversal then an incomplete trailing request"
fp_inc() {
    printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$TARGET" "$PORT"
    printf 'GET / HTTP/1.1\r\nHost: loca'
}
fp_case fp3_testpage_then_incomplete fp_inc

finish