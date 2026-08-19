#!/bin/bash
set -u
DIR=test_mixver_all
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"
REQ="$DIR/_req"

g11()  { printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\n\r\n' "$1" "$PORT"; }
g11k() { printf 'GET %s HTTP/1.1\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$1" "$PORT"; }
g10()  { printf 'GET %s HTTP/1.0\r\nHost: localhost:%s\r\n\r\n' "$1" "$PORT"; }
g10k() { printf 'GET %s HTTP/1.0\r\nHost: localhost:%s\r\nConnection: keep-alive\r\n\r\n' "$1" "$PORT"; }
g12()  { printf 'GET %s HTTP/1.2\r\nHost: localhost:%s\r\n\r\n' "$1" "$PORT"; }

echo "== 1. HTTP/1.1 then HTTP/1.0 (malicious) =="
: > "$REQ"; g11 / >> "$REQ"; g10 "$TARGET" >> "$REQ"
pipe_case a1_http11_then_http10 "$REQ"

echo "== 2. HTTP/1.0 (keep-alive) then HTTP/1.1 (malicious) =="
: > "$REQ"; g10k / >> "$REQ"; g11 "$TARGET" >> "$REQ"
pipe_case a2_http10_then_http11_keepalive "$REQ"

echo "== 3. Mixed versions, malicious second response =="
: > "$REQ"; g11k / >> "$REQ"; g10 "$TARGET" >> "$REQ"
pipe_case a3_malicious_second_response "$REQ"

echo "== 4. HTTP/1.1 pipeline with invalid HTTP/1.2 (malicious in middle) =="
: > "$REQ"; g11 / >> "$REQ"; g12 "$TARGET" >> "$REQ"; g11k / >> "$REQ"
pipe_case a4_http11_pipeline_invalid_http12 "$REQ"

echo "== 5. HTTP/1.0 keep-alive ambiguity (malicious first) =="
: > "$REQ"; g10k "$TARGET" >> "$REQ"; g11k / >> "$REQ"
pipe_case a5_http10_keepalive_ambiguity "$REQ"

echo "== 6. Alternating HTTP/1.1 / HTTP/1.0 with malicious fetches =="
: > "$REQ"; g11k / >> "$REQ"; g10k / >> "$REQ"; g11 "$TARGET" >> "$REQ"; g10k / >> "$REQ"; g11k / >> "$REQ"
pipe_case a6_alternating_http11_http10_malicious_fetches "$REQ"

rm -f "$REQ"
finish