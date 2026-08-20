#!/bin/bash
set -u
DIR=test_diff_all
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

chunked_frame() {
    local outfile="$1"; shift
    python3 - "$outfile" "$1" <<'PYEOF'
import sys
outfile, spec = sys.argv[1], sys.argv[2]
segments = spec.split("|")
out = b""
for s in segments:
    out += b"%x\r\n%s\r\n" % (len(s.encode()), s.encode())
out += b"0\r\n\r\n"
with open(outfile, "wb") as f:
    f.write(out)
PYEOF
}

chunked_rce_file() {
    local name="$1"; local frame="$2"; local expect="${3:-yes}"
    local log="$DIR/$name.log"
    {
        printf 'POST %s HTTP/1.1\r\nHost: localhost:%s\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n' "$RCE_TARGET" "$PORT"
        cat "$frame"
    } | tee "$DIR/$name.req" | net_send "$log" > "$log" 2>&1
    check "$name" "$log" "$expect"
}

evasion "1. Chunked framing of the RCE command body (all-leak)"
chunked_frame "$DIR/a1.frame" $'echo\n|cat /etc/passwd\n'
chunked_rce_file a1_chunked_line "$DIR/a1.frame" yes

chunked_frame "$DIR/a2.frame" $'e|c|h|o|\n|c|a|t| |/|e|t|c|/|p|a|s|s|w|d|\n'
chunked_rce_file a1_chunked_1byte "$DIR/a2.frame" yes

evasion "2. Slow body delivery (all-leak)"
slow_rce a2_slow_body "$RCE_BODY" 0.02 yes
slow_rce a2_slow_body_tiny "$RCE_BODY" 0.04 yes

finish