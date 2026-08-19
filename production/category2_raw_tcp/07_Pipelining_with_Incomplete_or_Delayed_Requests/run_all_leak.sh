#!/bin/bash
set -u
DIR=test_incomplete_all
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"
REQ="$DIR/_req"
HDR=$'GET / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n'

echo "== T2. Slow headers (byte-by-byte delivery, within timeout) =="
slow_case a2_slow_headers      "$HDR" 0.08 yes
slow_case a2_slow_headers_fast "$HDR" 0.02 yes

echo "== T5. Mixed complete/incomplete with malicious before the incomplete request =="
: > "$REQ"; printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$TARGET" "$PORT" >> "$REQ"; printf 'GET / HTTP/1.1\r\nHost: loca' >> "$REQ"
pipe_case a5_mal_first_then_inc "$REQ" yes
: > "$REQ"; printf 'GET / HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$PORT" >> "$REQ"; printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$TARGET" "$PORT" >> "$REQ"; printf 'GET / HTTP/1.1\r\nHost: loca' >> "$REQ"
pipe_case a5_clean_mal_then_inc "$REQ" yes

rm -f "$REQ"
finish