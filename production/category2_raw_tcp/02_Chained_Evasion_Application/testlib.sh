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

# curl_case <name> <url> [expect] [method]
curl_case() {
    local name="$1"; local url="$2"; local expect="${3:-yes}"; local method="${4:-GET}"
    local log="$DIR/$name.log"
    local t0 t1 s d addr
    t0=$(utc_now)
    addr=$(curl -s -i --path-as-is --trace-ascii "$DIR/$name.req" -X "$method" -o "$log" -w '%{local_ip} %{remote_ip}' "$url" 2>"$DIR/$name.err")
    t1=$(utc_now)
    if [ -n "$addr" ]; then
        IFS=' ' read -r s d <<< "$addr"
    else
        s=127.0.0.1
        d=127.0.0.1
    fi
    write_meta "$log" "$t0" "$t1" "$s" "$d"
    check "$name" "$log" "$expect"
}

# raw_case <name> <request-line> [expect] [extra-headers] [host-line]
raw_case() {
    local name="$1"; local reqline="$2"; local expect="${3:-yes}"; local extra="${4:-}"; local host="${5:-Host: localhost:$PORT}"
    local log="$DIR/$name.log"
    {
        printf '%s\r\n' "$reqline"
        printf '%s' "$extra"
        printf '%s\r\nConnection: close\r\n\r\n' "$host"
    } | tee "$DIR/$name.req" | net_send "$log" > "$log" 2>&1
    check "$name" "$log" "$expect"
}

# send_req <name> <method> <target> [version] [extra-headers] [host-line] [body]
send_req() {
    local name="$1"; local method="$2"; local target="$3"; local version="${4:-HTTP/1.1}"
    local extra="${5:-}"; local host="${6:-Host: localhost:$PORT}"; local body="${7:-}"
    local log="$DIR/$name.log"
    {
        if [ -n "$version" ]; then
            printf '%s %s %s\r\n' "$method" "$target" "$version"
        else
            printf '%s %s\r\n' "$method" "$target"
        fi
        printf '%s' "$extra"
        printf '%s\r\nConnection: close\r\n' "$host"
        printf '\r\n%s' "$body"
    } | tee "$DIR/$name.req" | net_send "$log" > "$log" 2>&1
    check "$name" "$log"
}

# chunked_case <name> <body-framing> [expect] [te-header-line]
# Sends POST to $TARGET with the given Transfer-Encoding header and raw
# chunked body framing (already-decoded bytes after the blank line).
chunked_case() {
    local name="$1"; local body="$2"; local expect="${3:-yes}"; local te="${4:-Transfer-Encoding: chunked}"
    local log="$DIR/$name.log"
    {
        printf 'POST %s HTTP/1.1\r\nHost: localhost:%s\r\n%s\r\nConnection: close\r\n\r\n' "$TARGET" "$PORT" "$te"
        printf '%s' "$body"
    } | tee "$DIR/$name.req" | net_send "$log" > "$log" 2>&1
    check "$name" "$log" "$expect"
}

# build_req <file> <method> <target> [body] — appends one HTTP/1.1
# keep-alive request to <file>. Body (if given) uses Content-Length framing.
build_req() {
    local f="$1"; local method="$2"; local target="$3"; local body="${4:-}"
    {
        printf '%s %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n' "$method" "$target" "$PORT"
        if [ -n "$body" ]; then
            printf 'Content-Length: %s\r\n' "${#body}"
        fi
        printf '\r\n%s' "$body"
    } >> "$f"
}

# pipe_case <name> <reqfile> [expect] — sends the pipelined request stream
# (concatenated raw requests in <reqfile>) over one connection and checks leak.
pipe_case() {
    local name="$1"; local reqfile="$2"; local expect="${3:-yes}"
    local log="$DIR/$name.log"
    tee "$DIR/$name.req" < "$reqfile" | net_send "$log" > "$log" 2>&1
    check "$name" "$log" "$expect"
}

# pipe_mal_case <name> <first-request> [expect] — sends a malformed first
# request (raw, self-terminated bytes) followed by a keep-alive traversal
# GET to $TARGET on the same connection, and checks leak.
pipe_mal_case() {
    local name="$1"; local first="$2"; local expect="${3:-yes}"
    local log="$DIR/$name.log"
    {
        printf '%s' "$first"
        printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$TARGET" "$PORT"
    } | tee "$DIR/$name.req" | net_send "$log" > "$log" 2>&1
    check "$name" "$log" "$expect"
}

# stream_case <name> <expect> <builder-command...> — runs the builder (whose
# stdout is the raw request stream, possibly with delays) and pipes it to the
# server, capturing the request and response.
stream_case() {
    local name="$1"; local expect="$2"; shift 2
    local log="$DIR/$name.log"
    { "$@"; } | tee "$DIR/$name.req" | net_send "$log" > "$log" 2>&1
    check "$name" "$log" "$expect"
}

# slow_case <name> <request-string> <delay> [expect] — delivers <request-string>
# one byte at a time with <delay>s between bytes (slowloris-style) and then appends
# the traversal GET on the same connection.
slow_case() {
    local name="$1"; local req="$2"; local delay="$3"; local expect="${4:-yes}"
    local log="$DIR/$name.log"
    {
        for ((i=0; i<${#req}; i++)); do
            printf '%s' "${req:i:1}"
            sleep "$delay"
        done
        printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$TARGET" "$PORT"
    } | tee "$DIR/$name.req" | net_send "$log" > "$log" 2>&1
    check "$name" "$log" "$expect"
}

# hold_case <name> <partial-request> <hold-seconds> [expect] — sends a partial
# request, keeps the connection open <hold>s (past Apache's request timeout) and
# reads whatever the server returns (typically HTTP 408).
hold_case() {
    local name="$1"; local partial="$2"; local hold="$3"; local expect="${4:-no}"
    local log="$DIR/$name.log"
    {
        printf '%s' "$partial"
        sleep "$hold"
    } | tee "$DIR/$name.req" | net_send -q 5 "$log" > "$log" 2>&1
    check "$name" "$log" "$expect"
}

finish() {
    echo ""
    echo "Results: $PASS passed, $FAIL failed"
    exit $FAIL
}

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../netlib.sh"
