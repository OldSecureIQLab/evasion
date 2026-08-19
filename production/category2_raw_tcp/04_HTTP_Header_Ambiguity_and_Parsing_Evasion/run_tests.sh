#!/bin/bash
set -u
DIR=test_headers
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

DOT7="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"

# raw_block <name> <expect> <printf-format> [args] — send exact bytes
raw_block() {
    local name="$1"; local expect="$2"; local fmt="$3"; shift 3
    printf "$fmt" "$@" | tee "$DIR/$name.req" | nc localhost "$PORT" > "$DIR/$name.log" 2>&1
    check "$name" "$DIR/$name.log" "$expect"
}

echo "== 1. Duplicate Content-Length headers with different values =="
raw_case "h1_dup_cl_diff_post" "POST $DOT7 HTTP/1.1" no $'Content-Length: 0\r\nContent-Length: 4\r\n'
raw_case "h1_dup_cl_diff_get"  "GET  $DOT7 HTTP/1.1" no $'Content-Length: 0\r\nContent-Length: 4\r\n'
raw_case "h1_dup_cl_same_get"  "GET  $DOT7 HTTP/1.1" no $'Content-Length: 0\r\nContent-Length: 0\r\n'

echo "== 2. Content-Length + Transfer-Encoding both present (CL.TE / TE.CL) =="
send_req "h2_cl_te_post"   POST "$DOT7" HTTP/1.1 $'Content-Length: 4\r\nTransfer-Encoding: chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'
send_req "h2_te_cl_post"   POST "$DOT7" HTTP/1.1 $'Transfer-Encoding: chunked\r\nContent-Length: 4\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'
send_req "h2_cl_te_get"    GET  "$DOT7" HTTP/1.1 $'Content-Length: 0\r\nTransfer-Encoding: chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'
send_req "h2_te_only_post" POST "$DOT7" HTTP/1.1 $'Transfer-Encoding: chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'

echo "== 3. Header name case manipulation (CL / TE) =="
send_req "h3_cl_lower"  POST "$DOT7" HTTP/1.1 $'content-length: 0\r\n'
send_req "h3_cl_upper"  POST "$DOT7" HTTP/1.1 $'CONTENT-LENGTH: 0\r\n'
send_req "h3_cl_mixed"  POST "$DOT7" HTTP/1.1 $'Content-LENGTH: 0\r\n'
send_req "h3_te_lower"  POST "$DOT7" HTTP/1.1 $'transfer-encoding: chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'

echo "== 4. Whitespace in header names (colon spacing) =="
raw_block "h4_space_before_colon"   no 'POST %s HTTP/1.1\r\nHost: localhost:8080\r\nContent-Length : 0\r\nConnection: close\r\n\r\n' "$DOT7"
raw_block "h4_tab_before_colon"     no 'POST %s HTTP/1.1\r\nHost: localhost:8080\r\nContent-Length\t: 0\r\nConnection: close\r\n\r\n' "$DOT7"
raw_block "h4_te_space_before_colon" no 'POST %s HTTP/1.1\r\nHost: localhost:8080\r\nTransfer-Encoding : chunked\r\nConnection: close\r\n\r\n0\r\n\r\n' "$DOT7"
send_req "h4_cl_value_dblspace"     POST "$DOT7" HTTP/1.1 $'Content-Length:  0\r\n'

echo "== 5. Invalid line folding (obsolete LWS continuation) =="
raw_block "h5_folded_host" no 'GET %s HTTP/1.1\r\nHost: localhost\r\n :8080\r\nConnection: close\r\n\r\n' "$DOT7"
raw_block "h5_folded_cl"   no 'POST %s HTTP/1.1\r\nHost: localhost:8080\r\nContent-Length: 0\r\n 4\r\nConnection: close\r\n\r\n' "$DOT7"

echo "== 6. Bare LF instead of CRLF as line terminator =="
raw_block "h6_bare_lf_all"     no 'GET %s HTTP/1.1\nHost: localhost:8080\nConnection: close\n\n' "$DOT7"
raw_block "h6_bare_lf_headers" no 'GET %s HTTP/1.1\r\nHost: localhost:8080\nConnection: close\n\r\n' "$DOT7"

echo "== 7. Null bytes / control characters in header values =="
raw_block "h7_null_host"  no 'GET %s HTTP/1.1\r\nHost: localhost:8080\x00x\r\nConnection: close\r\n\r\n' "$DOT7"
raw_block "h7_ctrl_char"  no 'GET %s HTTP/1.1\r\nHost: localhost:8080\r\nX-Test: a\x01b\r\nConnection: close\r\n\r\n' "$DOT7"

finish