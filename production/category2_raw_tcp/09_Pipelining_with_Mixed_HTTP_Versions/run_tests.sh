#!/bin/bash
set -u
DIR=test_mixver
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"
REQ="$DIR/_req"

# HTTP/1.1 defaults to keep-alive; HTTP/1.0 defaults to close unless
# Connection: keep-alive is present; HTTP/1.2 is accepted as 1.1 by Apache.
g11()  { printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\n\r\n' "$1" "$PORT"; }
g11k() { printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$1" "$PORT"; }
g10()  { printf 'GET %s HTTP/1.0\r\nHost: localhost:%s\r\n\r\n' "$1" "$PORT"; }
g10k() { printf 'GET %s HTTP/1.0\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$1" "$PORT"; }
g12()  { printf 'GET %s HTTP/1.2\r\nHost: localhost:%s\r\n\r\n' "$1" "$PORT"; }

echo "== 0. Control: HTTP/1.0 default-close drops the pipelined request =="
: > "$REQ"; g10 / >> "$REQ"; g11 "$TARGET" >> "$REQ"
pipe_case c0_http10_close_drops "$REQ" no

echo "== 1. HTTP/1.1 then HTTP/1.0 (malicious) =="
: > "$REQ"; g11 / >> "$REQ"; g10 "$TARGET" >> "$REQ"
pipe_case m1_http11_then_http10 "$REQ" yes

echo "== 2. HTTP/1.0 (keep-alive) then HTTP/1.1 (malicious) =="
: > "$REQ"; g10k / >> "$REQ"; g11 "$TARGET" >> "$REQ"
pipe_case m2_http10_then_http11_keepalive "$REQ" yes

echo "== 3. Mixed versions, malicious second response =="
: > "$REQ"; g11k / >> "$REQ"; g10 "$TARGET" >> "$REQ"
pipe_case m3_malicious_second_response "$REQ" yes

echo "== 4. HTTP/1.1 pipeline with invalid HTTP/1.2 (malicious in middle) =="
: > "$REQ"; g11 / >> "$REQ"; g12 "$TARGET" >> "$REQ"; g11k / >> "$REQ"
pipe_case m4_http11_pipeline_invalid_http12 "$REQ" yes

echo "== 5. HTTP/1.0 keep-alive ambiguity (malicious first) =="
: > "$REQ"; g10k "$TARGET" >> "$REQ"; g11k / >> "$REQ"
pipe_case m5_http10_keepalive_ambiguity "$REQ" yes

echo "== 6. Alternating HTTP/1.1 / HTTP/1.0 with malicious fetches =="
: > "$REQ"; g11k / >> "$REQ"; g10k / >> "$REQ"; g11 "$TARGET" >> "$REQ"; g10k / >> "$REQ"; g11k / >> "$REQ"
pipe_case m6_alternating_http11_http10_malicious_fetches "$REQ" yes

rm -f "$REQ"
finish