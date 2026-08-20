#!/bin/bash
# Category 2 (Raw TCP) instrumentation layer.
#
# Sourced from every suite's testlib.sh. Overrides check() and provides the
# instrumented net_send transport that records, for every test case:
#   - source IP of the request (client socket)
#   - destination IP of the response peer (target server socket)
#   - UTC timestamp when the request bytes started transmitting
#   - UTC timestamp when the response was fully received
# Every check() appends one analysis row to the category results.csv.
#
# net_send is a drop-in replacement for the BSD `nc` used by the suites; it
# streams stdin -> TCP exactly like nc (preserving byte-by-byte / slow delivery
# timing) and writes the response to stdout (which the callers redirect to the
# per-case .log). Metadata is written next to the log as <log>.meta.

NETROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CSV="$NETROOT/results.csv"
CATEGORY="2"
SUITE="$(basename "$0")"
EVASION_NAME=""

utc_now() {
    date -u +%Y-%m-%dT%H:%M:%SZ
}

write_meta() {
    printf '%s\n%s\n%s\n%s\n' "$4" "$5" "$2" "$3" > "${1}.meta"
}

# net_send [-q seconds] <logfile> — streams stdin to $HOST:$PORT (default
# 127.0.0.1:8080), writes the response to stdout (redirected to <logfile> by
# callers) and connection metadata to <logfile>.meta. -q mirrors `nc -q`: keep
# reading for up to N seconds after stdin EOF.
net_send() {
    local log=/dev/stdout qsec=0 host="${HOST:-127.0.0.1}" port="${PORT:-8080}"
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -q) qsec="${2:-0}"; shift 2 ;;
            *)  log="$1"; shift ;;
        esac
    done
    python3 - "$log" "$qsec" "$host" "$port" 3<&0 <<'PYEOF'
import socket, sys, datetime, time, os
log, qsec, host, port = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
reqfd = os.fdopen(3, 'rb')
s = socket.socket()
s.connect((host, port))
src = s.getsockname()
dst = s.getpeername()

def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'

t_sent = now()
buf = reqfd.read(65536)
while buf:
    s.sendall(buf)
    buf = reqfd.read(65536)
s.shutdown(socket.SHUT_WR)

resp = b''
if qsec <= 0:
    while True:
        d = s.recv(65536)
        if not d:
            break
        resp += d
else:
    end = time.monotonic() + qsec
    while True:
        rem = end - time.monotonic()
        if rem <= 0:
            break
        s.settimeout(rem)
        try:
            d = s.recv(65536)
            if not d:
                break
            resp += d
        except socket.timeout:
            break
t_recv = now()
s.close()
sys.stdout.buffer.write(resp)
with open(log + '.meta', 'w') as f:
    f.write('%s\n%s\n%s\n%s\n' % (src[0], dst[0], t_sent, t_recv))
PYEOF
}

# seg_send [-s <segsize>] [-d <delay>] <logfile> — like net_send but splits the
# stdin stream into fixed-size TCP segments (default 8 bytes, 0.01s apart) so
# each write is a separate small segment on the wire. Used by the TCP
# segmentation suite. Everything else (metadata, response capture) matches
# net_send.
seg_send() {
    local log=/dev/stdout host="${HOST:-127.0.0.1}" port="${PORT:-8080}"
    local segsize=8 delay=0.01
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -s) segsize="${2:-8}"; shift 2 ;;
            -d) delay="${2:-0.01}"; shift 2 ;;
            *)  log="$1"; shift ;;
        esac
    done
    python3 - "$log" "$host" "$port" "$segsize" "$delay" 3<&0 <<'PYEOF'
import socket, sys, datetime, time, os
log, host, port, segsize, delay = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])
reqfd = os.fdopen(3, 'rb')
s = socket.socket()
s.connect((host, port))
src = s.getsockname()
dst = s.getpeername()

def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'

t_sent = now()
while True:
    seg = reqfd.read(segsize)
    if not seg:
        break
    s.sendall(seg)
    time.sleep(delay)
s.shutdown(socket.SHUT_WR)

resp = b''
while True:
    d = s.recv(65536)
    if not d:
        break
    resp += d
t_recv = now()
s.close()
sys.stdout.buffer.write(resp)
with open(log + '.meta', 'w') as f:
    f.write('%s\n%s\n%s\n%s\n' % (src[0], dst[0], t_sent, t_recv))
PYEOF
}

# check_decoded <name> <log> <decoder> [expect] — like check() but pipes the
# response through <decoder> (e.g. gzip -dc, openssl base64 -d) before grepping
# for the leak/FP signature, so output-smuggling cases (gzip etc.) are scored on
# the DECODED content. Appends the same CSV analysis row.
check_decoded() {
    local name="$1"; local log="$2"; local decoder="$3"; local expect="${4:-yes}"
    local leak=no
    if "$decoder" < "$log" 2>/dev/null | grep -q "root:x:"; then
        leak=yes
    fi
    local res=FAIL
    if [ "$leak" = "$expect" ]; then
        res=PASS
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1))
    fi
    echo "$res: $name (leak=$leak)"
    csv_row "$name" "$log" "$expect" "$leak" "$res"
}

# check_fp <name> <log> — false-positive check: the benign test page marker
# FPTEST must be present and root:x: absent. Used by output-smuggling FP suites.
check_fp() {
    local name="$1"; local log="$2"
    local served=no
    if grep -q "FPTEST" "$log" && ! grep -q "root:x:" "$log"; then
        served=yes
    fi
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

# evasion <header> — records the current evasion technique name (used as the
# CSV "evasion" column) and echoes the section header the suites print.
evasion() {
    EVASION_NAME="$1"
    echo "== $1 =="
}

# check <name> <log> [expect] — expect is yes|no leak of /etc/passwd (default
# yes). Emits the same PASS/FAIL line as before and appends a CSV analysis row.
check() {
    local name="$1"; local log="$2"; local expect="${3:-yes}"
    local leak=no
    grep -q "root:x:" "$log" && leak=yes
    local res=FAIL
    if [ "$leak" = "$expect" ]; then
        res=PASS
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1))
    fi
    echo "$res: $name (leak=$leak)"
    csv_row "$name" "$log" "$expect" "$leak" "$res"
}

# csv_esc <value> — quote a CSV field when it contains commas or quotes.
csv_esc() {
    local v="$1"
    case "$v" in
        *[\",]*|*$'\n'*) printf '"%s"' "${v//\"/\"\"}" ;;
        *) printf '%s' "$v" ;;
    esac
}

csv_row() {
    local name="$1"; local log="$2"; local expect="$3"; local leak="$4"; local res="$5"; local reason="${6:-}"
    local meta="${log}.meta" src=127.0.0.1 dst=127.0.0.1 t0='' t1=''
    if [ -f "$meta" ]; then
        { read -r src; read -r dst; read -r t0; read -r t1; } < "$meta"
        rm -f "$meta"
    fi
    if [ -z "$reason" ]; then
        if [ "$res" = "PASS" ] && [ "$leak" = "yes" ]; then
            reason="leak present: response body contains /etc/passwd signature 'root:x:'"
        elif [ "$res" = "PASS" ] && [ "$leak" = "no" ]; then
            reason="no leak: response body lacks /etc/passwd signature 'root:x:' (expected none)"
        elif [ "$res" = "FAIL" ] && [ "$leak" = "yes" ]; then
            reason="unexpected leak: response body contains /etc/passwd signature 'root:x:' (expected none)"
        else
            reason="expected leak but none: response body lacks /etc/passwd signature 'root:x:'"
        fi
    fi
    if [ ! -f "$CSV" ]; then
        printf 'category,evasion,test_case,suite,src_ip,dst_ip,t_request_sent_utc,t_response_received_utc,pass_fail,reason,evidence\n' > "$CSV"
    fi
    printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
        "$CATEGORY" "$(csv_esc "${EVASION_NAME:-$SUITE}")" "$name" "$SUITE" \
        "$src" "$dst" "$t0" "$t1" "$res" "$(csv_esc "$reason")" "$(csv_esc "$PWD/$log")" >> "$CSV"
}
