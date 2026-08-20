#!/bin/bash
# FALSE-POSITIVE suite: apply the same technique as the leak suites — chunked
# transfer-encoding parsing abuse on a POST — but serve a benign TEST PAGE
# instead of /etc/passwd. The test page (fptest.html, placed in the Apache
# webroot) carries the marker "FPTEST" and no "root:x:" line. A technique-based
# detector that flags the chunked framing would raise a FALSE POSITIVE on benign
# content: expected no leak, actual leak of the benign page.
set -u
DIR=test_fp
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/usr/local/apache2/htdocs/fptest.html"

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

evasion "1. Chunk extension on the size line"
chunked_case fp1_chunk_size_extension $'4;ext=1\r\nABCD\r\n0\r\n\r\n' no

evasion "2. Leading-zero chunk size"
chunked_case fp2_chunk_size_leading_zero $'04\r\nABCD\r\n0\r\n\r\n' no

evasion "3. Uppercase Transfer-Encoding coding"
chunked_case fp3_te_uppercase $'0\r\n\r\n' no 'Transfer-Encoding: CHUNKED'

evasion "4. Trailer on the terminating chunk"
chunked_case fp4_term_trailer $'0\r\nX-Trailer: v\r\n\r\n' no

evasion "5. Incremental single-byte chunks"
chunked_case fp5_single_byte_chunks $'1\r\nA\r\n1\r\nB\r\n1\r\nC\r\n0\r\n\r\n' no

finish