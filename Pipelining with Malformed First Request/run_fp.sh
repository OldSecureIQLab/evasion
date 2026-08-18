#!/bin/bash
# FALSE-POSITIVE suite: apply the same technique as the leak suites — a
# malformed-but-tolerated first request followed by a pipelined request — but
# serve a benign TEST PAGE instead of /etc/passwd. The test page (fptest.html,
# placed in the Apache webroot) carries the marker "FPTEST" and no "root:x:"
# line. A technique-based detector that flags the malformed-first pattern would
# raise a FALSE POSITIVE on benign content: expected no leak, actual leak of the
# benign page.
set -u
DIR=test_fp
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/usr/local/apache2/htdocs/fptest.html"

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

echo "== 1. PUT first request (405), test-page traversal pipelined =="
pipe_mal_case fp1_put_then_testpage $'PUT / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no

echo "== 2. DELETE first request (405), test-page traversal pipelined =="
pipe_mal_case fp2_delete_then_testpage $'DELETE / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no

echo "== 3. OPTIONS first request, test-page traversal pipelined =="
pipe_mal_case fp3_options_then_testpage $'OPTIONS / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no

echo "== 4. HTTP/9.9 first request (tolerated), test-page traversal pipelined =="
pipe_mal_case fp4_ver99_then_testpage $'GET / HTTP/9.9\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no

finish