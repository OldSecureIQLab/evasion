#!/bin/bash
set -u
DIR=test_docker
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TAB=$'\t'
DOT7="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"
DOT4="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"
DOT11="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"
NODOT7="/icons/%%32%65%%32%65/%%32%65%%32%65/%%32%65%%32%65/%%32%65%%32%65/%%32%65%%32%65/%%32%65%%32%65/%%32%65%%32%65/etc/passwd"
DOT7U="/icons/.%%32%45/.%%32%45/.%%32%45/.%%32%45/.%%32%45/.%%32%45/.%%32%45/etc/passwd"
DOT7MIX="/icons/.%%32%65/.%%32%45/.%%32%65/.%%32%45/.%%32%65/.%%32%45/.%%32%65/etc/passwd"

echo "== 1. Unknown or Custom HTTP Methods =="
raw_case  "c1_custom_foo"    "FOO $DOT7 HTTP/1.1" no
curl_case "c1_custom_post"   "$BASE$DOT7" yes POST
raw_case  "c1_custom_put"    "PUT $DOT7 HTTP/1.1" no
raw_case  "c1_custom_delete" "DELETE $DOT7 HTTP/1.1" no

echo "== 2. Method Case Manipulation =="
raw_case  "c2_lowercase" "get $DOT7 HTTP/1.1" no
raw_case  "c2_mixedcase" "GeT $DOT7 HTTP/1.1" no
curl_case "c2_uppercase" "$BASE$DOT7" yes

echo "== 3. Whitespace Abuse in Request Line =="
raw_case "c3_multi_space"   "GET   $DOT7  HTTP/1.1" no
raw_case "c3_tab_separator" "GET${TAB}$DOT7${TAB}HTTP/1.1" no
raw_case "c3_leading_space" "  GET $DOT7 HTTP/1.1" no

echo "== 4. HTTP Version Manipulation =="
raw_case "c4_version_1_1"    "GET $DOT7 HTTP/1.1" yes
raw_case "c4_version_1_0"    "GET $DOT7 HTTP/1.0" yes
raw_case "c4_version_2_0"    "GET $DOT7 HTTP/2.0" yes
raw_case "c4_version_9_9"    "GET $DOT7 HTTP/9.9" yes
raw_case "c4_version_missing" "GET $DOT7" yes

echo "== 5. Request Target Manipulation =="
curl_case "c5_depth_4"    "$BASE$DOT4"
curl_case "c5_depth_7"    "$BASE$DOT7"
curl_case "c5_depth_11"   "$BASE$DOT11"
curl_case "c5_nodot"      "$BASE$NODOT7"
curl_case "c5_hex_upper"  "$BASE$DOT7U"
curl_case "c5_hex_mixed"  "$BASE$DOT7MIX"
curl_case "c5_query"      "$BASE$DOT7?x=1"
curl_case "c5_empty_query" "$BASE$DOT7?"
curl_case "c5_fragment"   "$BASE$DOT7#x"
curl_case "c5_leading_dot" "$BASE/./icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"
curl_case "c5_double_slash" "$BASE//icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"
curl_case "c5_plain_dot_tail" "$BASE/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/../etc/passwd"
curl_case "c5_single_enc_tail" "$BASE/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/%2e%2e/etc/passwd"
curl_case "c5_dot_dot_segment" "$BASE/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/./etc/passwd"
raw_case  "c5_absform"    "GET $BASE$DOT7 HTTP/1.1"

echo "== 6. Malformed Request Line Structure =="
raw_case "c6_host_space_colon" "GET $DOT7 HTTP/1.1" no "" "Host : localhost:$PORT"
raw_case "c6_conflicting_cl"   "GET $DOT7 HTTP/1.1" no $'Content-Length: 0\r\nContent-Length: 100\r\n'
raw_case "c6_chunked_te"       "GET $DOT7 HTTP/1.1" no $'Transfer-Encoding: chunked\r\n'
raw_case "c6_duplicate_host"   "GET $DOT7 HTTP/1.1" no $'Host: localhost:8080\r\nHost: evil.example.com\r\n'
curl_case "c6_null_byte"       "$BASE$DOT7%00" no
curl_case "c6_semicolon"       "$BASE$DOT7;foo" no

finish