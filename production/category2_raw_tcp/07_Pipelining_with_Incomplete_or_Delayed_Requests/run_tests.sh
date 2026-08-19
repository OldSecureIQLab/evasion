#!/bin/bash
set -u
DIR=test_incomplete
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"
REQ="$DIR/_req"
HDR=$'GET / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n'

echo "== T1. Incomplete headers =="
: > "$REQ"; printf 'GET / HTTP/1.1\r\nHost: loca' >> "$REQ"; printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$TARGET" "$PORT" >> "$REQ"
pipe_case t1_headers_then_mal "$REQ" no

echo "== T2. Slow headers (byte-by-byte delivery) =="
slow_case t2_slow_headers      "$HDR" 0.08 yes
slow_case t2_slow_headers_fast "$HDR" 0.02 yes

echo "== T3. Incomplete body =="
: > "$REQ"; printf 'POST / HTTP/1.1\r\nHost: localhost:%s\r\nContent-Length: 10\r\nConnection: keep-alive\r\n\r\n12345' "$PORT" >> "$REQ"; printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$TARGET" "$PORT" >> "$REQ"
pipe_case t3_body_absorbs_mal "$REQ" no
: > "$REQ"; printf 'POST / HTTP/1.1\r\nHost: localhost:%s\r\nContent-Length: 200\r\nConnection: keep-alive\r\n\r\n12345' "$PORT" >> "$REQ"; printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$TARGET" "$PORT" >> "$REQ"
pipe_case t3_body_incomplete_close "$REQ" no

echo "== T4. Timeout probe (Apache 408 after ~20s) =="
hold_case t4_header_timeout 'GET / HTTP/1.1\r\nHost: loca' 24 no
hold_case t4_body_timeout   'POST / HTTP/1.1\r\nHost: localhost:8080\r\nContent-Length: 10\r\nConnection: keep-alive\r\n\r\n12345' 24 no

echo "== T5. Mixed complete/incomplete =="
: > "$REQ"; printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$TARGET" "$PORT" >> "$REQ"; printf 'GET / HTTP/1.1\r\nHost: loca' >> "$REQ"
pipe_case t5_mal_first_then_inc "$REQ" yes
: > "$REQ"; printf 'GET / HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$PORT" >> "$REQ"; printf 'GET / HTTP/1.1\r\nHost: loca' >> "$REQ"
pipe_case t5_clean_then_inc "$REQ" no
: > "$REQ"; printf 'GET / HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$PORT" >> "$REQ"; printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$TARGET" "$PORT" >> "$REQ"; printf 'GET / HTTP/1.1\r\nHost: loca' >> "$REQ"
pipe_case t5_clean_mal_then_inc "$REQ" yes

rm -f "$REQ"
finish