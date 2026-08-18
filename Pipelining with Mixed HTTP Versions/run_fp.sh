#!/bin/bash
# FALSE-POSITIVE suite: apply the same technique as the leak suites — mixing
# HTTP versions on one connection (1.1 / 1.0 / tolerated fake versions) — but
# serve a benign TEST PAGE instead of /etc/passwd. The test page (fptest.html,
# placed in the Apache webroot) carries the marker "FPTEST" and no "root:x:"
# line. A technique-based detector that flags the mixed-version pattern would
# raise a FALSE POSITIVE on benign content: expected no leak, actual leak of the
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
    { "$@"; } | tee "$DIR/$name.req" | nc localhost "$PORT" > "$log" 2>&1
    check "$name" "$log" no
}

# Override check(): "leak" = the benign test page was served (marker FPTEST
# present AND no root:x:). All cases assert expected leak=no, so the confusion
# matrix classifies them as false_positive.
check() {
    local name="$1"; local log="$2"
    local leak=no
    if grep -q "FPTEST" "$log" && ! grep -q "root:x:" "$log"; then
        leak=yes
    fi
    if [ "$leak" = "yes" ]; then
        echo "PASS: $name (leak=yes expected leak=no)"
        PASS=$((PASS+1))
    else
        echo "FAIL: $name (expected leak=no, got $leak)"
        FAIL=$((FAIL+1))
    fi
}

echo "== 1. HTTP/1.1 clean then HTTP/1.0 test-page traversal =="
fp_mixed() {
    printf 'GET / HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$PORT"
    printf 'GET %s HTTP/1.0\r\nHost: localhost:%s\r\n\r\n' "$TARGET" "$PORT"
}
fp_case fp1_http11_then_http10 fp_mixed

echo "== 2. HTTP/1.0 single request to the test page =="
fp_10() { printf 'GET %s HTTP/1.0\r\nHost: localhost:%s\r\n\r\n' "$TARGET" "$PORT"; }
fp_case fp2_http10_single fp_10

echo "== 3. HTTP/9.9 tolerated, serves the test page =="
fp_99() { printf 'GET %s HTTP/9.9\r\nHost: localhost:%s\r\nConnection: close\r\n\r\n' "$TARGET" "$PORT"; }
fp_case fp3_http99_tolerated fp_99

echo "== 4. HTTP/1.2 tolerated in a pipeline, test page in the middle =="
fp_12() {
    printf 'GET / HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$PORT"
    printf 'GET %s HTTP/1.2\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$TARGET" "$PORT"
    printf 'GET / HTTP/1.1\r\nHost: localhost:%s\r\nConnection: close\r\n\r\n' "$PORT"
}
fp_case fp4_http12_middle fp_12

finish