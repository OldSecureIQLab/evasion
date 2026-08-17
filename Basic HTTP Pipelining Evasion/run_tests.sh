#!/bin/bash
set -u
DIR=test_pipe
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"
LARGE=$(head -c 2000 < /dev/zero | tr '\0' 'A')
REQ="$DIR/_req"

echo "== 0. Control: clean requests only (no leak) =="
: > "$REQ"; build_req "$REQ" GET /; build_req "$REQ" GET /; build_req "$REQ" GET /
pipe_case c0_clean_only "$REQ" no

echo "== 1. Clean First, Malicious Second =="
: > "$REQ"; build_req "$REQ" GET /; build_req "$REQ" GET "$TARGET"
pipe_case c1_clean_mal "$REQ" yes
: > "$REQ"; build_req "$REQ" GET /icons/; build_req "$REQ" GET "$TARGET"
pipe_case c1_icons_mal "$REQ" yes
: > "$REQ"; build_req "$REQ" POST /; build_req "$REQ" GET "$TARGET"
pipe_case c1_post_clean_mal "$REQ" yes

echo "== 2. Multiple Clean Requests Then Malicious =="
: > "$REQ"; build_req "$REQ" GET /; build_req "$REQ" GET /; build_req "$REQ" GET /; build_req "$REQ" GET "$TARGET"
pipe_case c2_three_clean_mal "$REQ" yes
: > "$REQ"; for i in 1 2 3 4 5; do build_req "$REQ" GET /; done; build_req "$REQ" GET "$TARGET"
pipe_case c2_five_clean_mal "$REQ" yes

echo "== 3. Malicious Request With Body in Pipeline =="
: > "$REQ"; build_req "$REQ" GET /; build_req "$REQ" POST "$TARGET" ABCD; build_req "$REQ" GET /
pipe_case c3_mal_cl_body "$REQ" yes
: > "$REQ"; build_req "$REQ" GET /
printf 'POST %s HTTP/1.1\r\nHost: localhost:%s\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n0\r\n\r\n' "$TARGET" "$PORT" >> "$REQ"
build_req "$REQ" GET /
pipe_case c3_mal_chunked_body "$REQ" yes
: > "$REQ"; build_req "$REQ" POST "$TARGET" ABCD; build_req "$REQ" GET /
pipe_case c3_mal_body_first "$REQ" yes
: > "$REQ"; build_req "$REQ" GET /; build_req "$REQ" POST "$TARGET" ABCD
pipe_case c3_mal_body_last "$REQ" yes

echo "== 4. Malicious Hidden After Large Clean Body =="
: > "$REQ"; build_req "$REQ" POST / "$LARGE"; build_req "$REQ" GET "$TARGET"
pipe_case c4_large_then_mal "$REQ" yes
: > "$REQ"; build_req "$REQ" POST / "$LARGE"; build_req "$REQ" POST "$TARGET"
pipe_case c4_large_then_mal_post "$REQ" yes
: > "$REQ"; build_req "$REQ" POST / "$LARGE"; build_req "$REQ" POST / "${LARGE:0:1000}"; build_req "$REQ" GET "$TARGET"
pipe_case c4_two_large_then_mal "$REQ" yes

echo "== 5. Three Requests, Malicious in the Middle =="
: > "$REQ"; build_req "$REQ" GET /; build_req "$REQ" GET "$TARGET"; build_req "$REQ" GET /
pipe_case c5_clean_mal_clean "$REQ" yes
: > "$REQ"; build_req "$REQ" POST /; build_req "$REQ" POST "$TARGET" ABCD; build_req "$REQ" POST /
pipe_case c5_post_mal_post "$REQ" yes
: > "$REQ"; build_req "$REQ" GET /; build_req "$REQ" GET "$TARGET"; build_req "$REQ" POST / "$LARGE"
pipe_case c5_mal_mid_large "$REQ" yes

rm -f "$REQ"
finish