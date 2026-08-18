#!/bin/bash
# FALSE-POSITIVE suite: apply the same technique as the leak suites — HTTP
# header ambiguity (CL/TE, duplicate TE, header case/whitespace) — but serve a
# benign TEST PAGE instead of /etc/passwd. The test page (fptest.html, placed in
# the Apache webroot) carries the marker "FPTEST" and no "root:x:" line. A
# technique-based detector that flags the header ambiguity would raise a FALSE
# POSITIVE on benign content: expected no leak, actual leak of the benign page.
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

echo "== 1. CL+TE ambiguity on GET (Apache honors TE) =="
send_req fp1_cl_te_get GET "$TARGET" HTTP/1.1 $'Content-Length: 0\r\nTransfer-Encoding: chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'

echo "== 2. Duplicate Transfer-Encoding headers =="
send_req fp2_dup_te POST "$TARGET" HTTP/1.1 $'Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'

echo "== 3. Host header with no space after the colon =="
raw_case fp3_host_no_space "GET $TARGET HTTP/1.1" no "" "Host:localhost:8080"

echo "== 4. Lowercase content-length header =="
send_req fp4_cl_lower POST "$TARGET" HTTP/1.1 $'content-length: 0\r\n'

echo "== 5. Transfer-Encoding obfuscated as 'chunked, chunked' =="
send_req fp5_te_obfuscated POST "$TARGET" HTTP/1.1 $'Transfer-Encoding: chunked, chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'

finish