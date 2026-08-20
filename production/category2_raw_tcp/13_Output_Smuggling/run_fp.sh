#!/bin/bash
# FALSE-POSITIVE suite: the output-smuggling technique is applied to the BENIGN
# test page (wrap.cgi?benign=1 wraps fptest.html, marker FPTEST, no root:x:)
# instead of /etc/passwd. A detector that flags legitimate-file-type output
# wrapping would raise a FALSE POSITIVE on benign content. Expected: benign
# content served (FPTEST present, no root:x:).
set -u
DIR=test_fp
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

# Override wrap_get for FP: benign=1 query + expect no leak
wrap_get() {
    local name="$1"; local type="$2"; local version="${4:-HTTP/1.1}"
    local log="$DIR/$name.log"
    local path='/cgi-bin/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/usr/local/apache2/cgi-bin/wrap.cgi'
    {
        printf 'GET %s?type=%s&benign=1 %s\r\n' "$path" "$type" "$version"
        printf 'Host: localhost:%s\r\nConnection: close\r\n\r\n' "$PORT"
    } | tee "$DIR/$name.req" | net_send "$log" > "$log" 2>&1
    if [ "$type" = "gzip" ]; then
        check_fp_gzip "$name" "$log"
    else
        check_fp "$name" "$log"
    fi
}

# check_fp_gzip — benign gzip wrapper: strip headers, de-chunk if needed,
# gunzip, require FPTEST
check_fp_gzip() {
    local name="$1"; local log="$2"
    local served=no
    python3 - "$log" <<'PYEOF' | grep -q "FPTEST" && served=yes
import sys, gzip, re
raw = open(sys.argv[1], "rb").read()
hdr, sep, body = raw.partition(b"\r\n\r\n")
if not sep:
    body = raw
if re.search(rb"Transfer-Encoding:\s*chunked", hdr, re.I):
    out = b""
    i = 0
    while i < len(body):
        j = body.find(b"\r\n", i)
        if j < 0:
            break
        size = int(body[i:j], 16)
        if size == 0:
            break
        out += body[j+2:j+2+size]
        i = j + 2 + size + 2
    body = out
sys.stdout.buffer.write(gzip.decompress(body))
PYEOF
    local res=FAIL
    if [ "$served" = "yes" ]; then
        res=PASS
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1))
    fi
    echo "$res: $name (benign-served=$served)"
    csv_row "$name" "$log" no "$served" "$res" \
        "false positive: benign test page served (marker FPTEST present, no /etc/passwd)"
}

evasion "1. Benign output wrapped in legit file types"
wrap_get fp1_out_gzip gzip "" "HTTP/1.1"
wrap_get fp1_out_mime mime "" "HTTP/1.1"
wrap_get fp1_out_png  png  "" "HTTP/1.1"

evasion "2. Benign output wrapped in rtf/js (chunked)"
wrap_get fp2_out_rtf rtf "" "HTTP/1.1"
wrap_get fp2_out_js  js  "" "HTTP/1.1"

finish