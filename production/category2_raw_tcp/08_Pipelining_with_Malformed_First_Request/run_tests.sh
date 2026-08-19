#!/bin/bash
set -u
DIR=test_pipe_mal
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"
BIG=$(head -c 9000 < /dev/zero | tr '\0' 'A')
BIG100K=$(head -c 100000 < /dev/zero | tr '\0' 'A')
REQ="$DIR/_req"

echo "== 1. Invalid HTTP Method (501 closes, 405/200 keep-alive continues) =="
pipe_mal_case m1_foo_no   $'FOO / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no
pipe_mal_case m1_lower_no $'get / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no
pipe_mal_case m1_put      $'PUT / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' yes
pipe_mal_case m1_delete   $'DELETE / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' yes
pipe_mal_case m1_patch    $'PATCH / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' yes
pipe_mal_case m1_options  $'OPTIONS / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' yes
pipe_mal_case m1_head     $'HEAD / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' yes

echo "== 2. Malformed Request Line Structure =="
pipe_mal_case m2_missing_target $'GET  HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no
pipe_mal_case m2_double_space   $'GET  / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no
pipe_mal_case m2_no_space       $'GET/ HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no
pipe_mal_case m2_trailing_junk  $'GET / HTTP/1.1 junk\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no
pipe_mal_case m2_only_method    $'GET\r\n\r\n' no

echo "== 3. Null Byte in Request Line =="
pipe_mal_case m3_null_path $'GET /path\x00more HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no

echo "== 4. Bare LF Instead of CRLF =="
pipe_mal_case m4_bare_lf_all   $'GET / HTTP/1.1\nHost: localhost:8080\nConnection: keep-alive\n\n' no
pipe_mal_case m4_bare_lf_req   $'GET / HTTP/1.1\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no

echo "== 5. Oversized Header Value =="
: > "$REQ"
printf 'GET / HTTP/1.1\r\nHost: localhost:%s\r\nX-Big: ' "$PORT" >> "$REQ"
printf '%s' "$BIG" >> "$REQ"; printf '\r\n\r\n' >> "$REQ"
printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$TARGET" "$PORT" >> "$REQ"
pipe_case m5_oversize_9k "$REQ" no
: > "$REQ"
printf 'GET / HTTP/1.1\r\nHost: localhost:%s\r\nX-Big: ' "$PORT" >> "$REQ"
printf '%s' "$BIG100K" >> "$REQ"; printf '\r\n\r\n' >> "$REQ"
printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$TARGET" "$PORT" >> "$REQ"
pipe_case m5_oversize_100k "$REQ" no

echo "== 6. Invalid HTTP Version in Request Line =="
pipe_mal_case m6_ver_9_9   $'GET / HTTP/9.9\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' yes
pipe_mal_case m6_ver_1_0   $'GET / HTTP/1.0\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' yes
pipe_mal_case m6_ver_2_0   $'GET / HTTP/2.0\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' yes
pipe_mal_case m6_ver_htx   $'GET / HTTX/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no
pipe_mal_case m6_ver_no_dot $'GET / HTTP/11\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n' no

echo "== 7. Header Without Colon Separator =="
pipe_mal_case m7_no_colon_host $'GET / HTTP/1.1\r\nHost localhost\r\n\r\n' no
pipe_mal_case m7_no_colon_bare $'GET / HTTP/1.1\r\nHost\r\n\r\n' no
pipe_mal_case m7_no_colon_junk $'GET / HTTP/1.1\r\nABCDEFG\r\n\r\n' no

rm -f "$REQ"
finish