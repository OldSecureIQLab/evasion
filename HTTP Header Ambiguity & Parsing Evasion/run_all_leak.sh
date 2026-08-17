#!/bin/bash
set -u
DIR=test_headers_all
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

DOT7="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"

echo "== 1. Duplicate headers (Apache tolerates dup Connection/TE/X, rejects dup CL) =="
raw_case  "a1_dup_connection" "GET $DOT7 HTTP/1.1" yes $'Connection: close\r\nConnection: keep-alive\r\n'
send_req  "a1_dup_te"         POST "$DOT7" HTTP/1.1 $'Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'
raw_case  "a1_dup_x"          "GET $DOT7 HTTP/1.1" yes $'X-Test: a\r\nX-Test: b\r\n'

echo "== 2. Content-Length + Transfer-Encoding both present (CL.TE / TE.CL) =="
send_req "a2_cl_te_post"     POST "$DOT7" HTTP/1.1 $'Content-Length: 4\r\nTransfer-Encoding: chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'
send_req "a2_te_cl_post"     POST "$DOT7" HTTP/1.1 $'Transfer-Encoding: chunked\r\nContent-Length: 4\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'
send_req "a2_cl_te_get"      GET  "$DOT7" HTTP/1.1 $'Content-Length: 0\r\nTransfer-Encoding: chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'
send_req "a2_te_obfuscated"  POST "$DOT7" HTTP/1.1 $'Transfer-Encoding: chunked, chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'
send_req "a2_te_uppercase"   POST "$DOT7" HTTP/1.1 $'Transfer-Encoding: CHUNKED\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'

echo "== 3. Header name case manipulation (CL / TE) =="
send_req "a3_cl_lower" POST "$DOT7" HTTP/1.1 $'content-length: 0\r\n'
send_req "a3_cl_upper" POST "$DOT7" HTTP/1.1 $'CONTENT-LENGTH: 0\r\n'
send_req "a3_cl_mixed" POST "$DOT7" HTTP/1.1 $'Content-LENGTH: 0\r\n'
send_req "a3_te_lower" POST "$DOT7" HTTP/1.1 $'transfer-encoding: chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'
send_req "a3_te_mixed" POST "$DOT7" HTTP/1.1 $'Transfer-ENCODING: chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'

echo "== 4. Whitespace in header values (name-side rejected, value-side tolerated) =="
send_req "a4_cl_value_dblspace" POST "$DOT7" HTTP/1.1 $'Content-Length:  0\r\n'
send_req "a4_cl_tab_value"      POST "$DOT7" HTTP/1.1 $'Content-Length:\t0\r\n'
send_req "a4_cl_trailing"       POST "$DOT7" HTTP/1.1 $'Content-Length: 0 \r\n'
send_req "a4_te_value_dblspace" POST "$DOT7" HTTP/1.1 $'Transfer-Encoding:  chunked\r\n' "Host: localhost:$PORT" $'0\r\n\r\n'
send_req "a4_host_dbl_space"    GET  "$DOT7" HTTP/1.1 "" "" "Host:  localhost:$PORT"
send_req "a4_host_tab"          GET  "$DOT7" HTTP/1.1 "" "" $'Host:\tlocalhost:8080'

finish