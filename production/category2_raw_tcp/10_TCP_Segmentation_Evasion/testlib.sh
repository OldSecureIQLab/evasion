#!/bin/bash
PORT=8080
BASE="http://localhost:$PORT"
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

# seg_case <name> <request-string> [segsize] [delay] [expect]
# Delivers <request-string> split into fixed-size TCP segments (segsize bytes
# each, delay seconds apart) so the traversal URL never appears contiguously in
# any single on-wire segment. Uses the instrumented seg_send transport.
seg_case() {
    local name="$1"; local req="$2"; local segsize="${3:-8}"; local delay="${4:-0.01}"; local expect="${5:-yes}"
    local log="$DIR/$name.log"
    printf '%s' "$req" > "$DIR/$name.req"
    {
        printf '%s' "$req"
    } | tee "$DIR/$name.seg" | seg_send -s "$segsize" -d "$delay" "$log" > "$log" 2>&1
    check "$name" "$log" "$expect"
}

finish() {
    echo ""
    echo "Results: $PASS passed, $FAIL failed"
    exit $FAIL
}

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../netlib.sh"