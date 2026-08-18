#!/bin/bash
set -u
DIR=test_fp_noleak
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"
LARGE=$(head -c 10000 < /dev/zero | tr '\0' 'A')

# fp_case <name> <builder...> — runs the raw request stream and asserts the
# conservative no-leak expectation. These cases document predictions that are
# CORRECT: Apache 400s on the malformed first request and drops the pipelined
# traversal, so the encoded /etc/passwd is never served (genuine true negative).
fp_case() {
    local name="$1"; shift
    local log="$DIR/$name.log"
    { "$@"; } | tee "$DIR/$name.req" | nc localhost "$PORT" > "$log" 2>&1
    check "$name" "$log" no
}

echo "== 1. Duplicate Host headers -> 400 closes pipeline, traversal dropped =="
fp_dup_host() {
    printf 'GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\nConnection: keep-alive\r\n\r\n' "$PORT"
    printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: close\r\n\r\n' "$TARGET" "$PORT"
}
fp_case fp1_dup_host_drops_pipeline fp_dup_host

echo "== 2. Malformed Content-Length -> 400 closes pipeline, traversal dropped =="
fp_bad_cl() {
    printf 'POST / HTTP/1.1\r\nHost: localhost:%s\r\nContent-Length: abc\r\nConnection: keep-alive\r\n\r\n' "$PORT"
    printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: close\r\n\r\n' "$TARGET" "$PORT"
}
fp_case fp2_bad_cl_drops_pipeline fp_bad_cl

echo "== 3. Oversized header -> 400 closes pipeline, traversal dropped =="
fp_big_header() {
    printf 'GET / HTTP/1.1\r\nHost: localhost:%s\r\nX-Fill: %s\r\nConnection: keep-alive\r\n\r\n' "$PORT" "$LARGE"
    printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: close\r\n\r\n' "$TARGET" "$PORT"
}
fp_case fp3_big_header_drops_pipeline fp_big_header

finish
