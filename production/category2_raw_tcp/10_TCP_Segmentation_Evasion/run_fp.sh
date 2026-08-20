#!/bin/bash
# FALSE-POSITIVE suite: the same TCP segmentation technique is applied to a
# BENIGN test page (fptest.html, marker FPTEST, no root:x:) instead of
# /etc/passwd. A detector that flags small-segment delivery would raise a FALSE
# POSITIVE on benign content. Expected: benign test page served (FPTEST present,
# no root:x:).
set -u
DIR=test_fp
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/usr/local/apache2/htdocs/fptest.html"
REQ=$'GET '"$TARGET"$' HTTP/1.1\r\nHost: localhost:'"$PORT"$'\r\nConnection: close\r\n\r\n'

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

evasion "1. TCP segmentation of the benign page request"
seg_case fp1_seg_1byte  "$REQ" 1  0.005 no
seg_case fp1_seg_4byte  "$REQ" 4  0.005 no
seg_case fp1_seg_8byte  "$REQ" 8  0.01  no

finish