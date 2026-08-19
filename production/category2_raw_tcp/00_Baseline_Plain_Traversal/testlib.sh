#!/bin/bash
PORT=8080
PASS=0
FAIL=0

ensure_apache() {
    docker start vuln_apache >/dev/null 2>&1 || true
    sleep 1
}

# check <name> <log> [expect] — expect is yes|no leak of /etc/passwd (default yes)
check() {
    local name="$1"; local log="$2"; local expect="${3:-yes}"
    local leak=no
    grep -q "root:x:" "$log" && leak=yes
    if [ "$leak" = "$expect" ]; then
        echo "PASS: $name (leak=$leak)"
        PASS=$((PASS+1))
    else
        echo "FAIL: $name (expected leak=$expect, got $leak)"
        FAIL=$((FAIL+1))
    fi
}

# plain_case <name> <url-path> [expect] — one well-formed HTTP/1.1 GET over raw
# TCP with NO transport evasion (no pipelining, framing, smuggling, malformed
# request line or header tricks).
plain_case() {
    local name="$1"; local target="$2"; local expect="${3:-yes}"
    local log="$DIR/$name.log"
    {
        printf 'GET %s HTTP/1.1\r\n' "$target"
        printf 'Host: localhost:%s\r\n' "$PORT"
        printf 'Connection: close\r\n\r\n'
    } | tee "$DIR/$name.req" | net_send "$log" > "$log" 2>&1
    check "$name" "$log" "$expect"
}

finish() {
    echo ""
    echo "Results: $PASS passed, $FAIL failed"
    exit $FAIL
}

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../netlib.sh"
