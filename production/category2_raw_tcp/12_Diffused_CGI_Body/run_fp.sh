#!/bin/bash
# FALSE-POSITIVE suite: the diffused CGI body technique is applied to a BENIGN
# CGI (test_cgi.sh returning the FPTEST marker) instead of the RCE. The chunked
# framing / slow-body shapes are identical. A technique-based detector would
# raise a FALSE POSITIVE on benign CGI input. Expected: benign output (FPTEST
# present, no root:x:).
set -u
DIR=test_fp
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

# Override: run against the benign CGI target and assert benign output
chunked_rce() {
    local name="$1"; local framing="$2"; local expect="${3:-no}"
    local log="$DIR/$name.log"
    {
        printf 'POST %s HTTP/1.1\r\nHost: localhost:%s\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n' "$FP_TARGET" "$PORT"
        cat "$framing"
    } | tee "$DIR/$name.req" | net_send "$log" > "$log" 2>&1
    check_fp "$name" "$log"
}

slow_rce() {
    local name="$1"; local body="$2"; local delay="$3"; local expect="${4:-no}"
    local log="$DIR/$name.log"
    {
        printf 'POST %s HTTP/1.1\r\nHost: localhost:%s\r\nContent-Length: %s\r\nConnection: close\r\n\r\n' "$FP_TARGET" "$PORT" "${#body}"
        for ((i=0; i<${#body}; i++)); do
            printf '%s' "${body:i:1}"
            sleep "$delay"
        done
    } | tee "$DIR/$name.req" | net_send "$log" > "$log" 2>&1
    check_fp "$name" "$log"
}

evasion "1. Chunked framing of a benign CGI body"
python3 - "$DIR/fp1.frame" <<'PYEOF'
import sys
with open(sys.argv[1], "wb") as f:
    f.write(b'9\r\nprintf FP\r\n5\r\nTEST\n\r\n0\r\n\r\n')
PYEOF
chunked_rce fp1_chunked_line "$DIR/fp1.frame" no

evasion "2. Slow body delivery of a benign CGI body"
slow_rce fp2_slow_body "$FP_BODY" 0.02 no

finish