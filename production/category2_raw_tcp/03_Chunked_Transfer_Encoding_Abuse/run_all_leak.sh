#!/bin/bash
set -u
DIR=test_chunked_all
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"

echo "== 1. Chunk Size in Different Numeric Representations (tolerated forms) =="
chunked_case "a1_size_decimal"    $'4\r\nABCD\r\n0\r\n\r\n'
chunked_case "a1_size_hex_lower"  $'a\r\nABCDEFGHIJ\r\n0\r\n\r\n'
chunked_case "a1_size_hex_upper"  $'A\r\nABCDEFGHIJ\r\n0\r\n\r\n'
chunked_case "a1_size_lead_zero"  $'04\r\nABCD\r\n0\r\n\r\n'
chunked_case "a1_size_trail_sp"   $'4 \r\nABCD\r\n0\r\n\r\n'
chunked_case "a1_size_trail_tab"  $'4\t\r\nABCD\r\n0\r\n\r\n'

echo "== 2. Chunk Extensions to Hide Payload =="
chunked_case "a2_ext_name_value"  $'4;foo=bar\r\nABCD\r\n0\r\n\r\n'
chunked_case "a2_ext_name_only"   $'4;foo\r\nABCD\r\n0\r\n\r\n'
chunked_case "a2_ext_quoted"      $'4;foo="bar"\r\nABCD\r\n0\r\n\r\n'
chunked_case "a2_ext_multi"       $'4;foo=bar;baz=qux\r\nABCD\r\n0\r\n\r\n'
chunked_case "a2_ext_empty_semi"  $'4;\r\nABCD\r\n0\r\n\r\n'
chunked_case "a2_ext_last_chunk"  $'0;done\r\n\r\n'

echo "== 3. Obfuscated Transfer-Encoding Header Value (tolerated forms) =="
chunked_case "a3_te_control"      $'0\r\n\r\n' yes 'Transfer-Encoding: chunked'
chunked_case "a3_te_upper"        $'0\r\n\r\n' yes 'Transfer-Encoding: CHUNKED'
chunked_case "a3_te_mixed"        $'0\r\n\r\n' yes 'Transfer-Encoding: Chunked'
chunked_case "a3_te_dblspace"     $'0\r\n\r\n' yes 'Transfer-Encoding:  chunked'
chunked_case "a3_te_tab"          $'0\r\n\r\n' yes $'Transfer-Encoding:\tchunked'
chunked_case "a3_te_trailspace"   $'0\r\n\r\n' yes 'Transfer-Encoding: chunked '
chunked_case "a3_te_duplicated"   $'0\r\n\r\n' yes 'Transfer-Encoding: chunked, chunked'
chunked_case "a3_te_idn_chunked"  $'0\r\n\r\n' yes 'Transfer-Encoding: identity, chunked'
chunked_case "a3_te_upper_multi"  $'0\r\n\r\n' yes 'Transfer-Encoding: CHUNKED, chunked'

echo "== 4. Malformed Chunk Terminator (tolerated forms) =="
chunked_case "a4_term_normal"        $'0\r\n\r\n'
chunked_case "a4_term_extra_crlf"    $'0\r\n\r\n\r\n'
chunked_case "a4_term_trailer"       $'0\r\nX-Trailer: v\r\n\r\n'
chunked_case "a4_term_multi_trailer" $'0\r\nX-Trailer: v\r\nX-Trailer2: w\r\n\r\n'
chunked_case "a4_term_0_garbage"     $'0\r\n\r\ngarbage'

echo "== 5. Incremental Single Byte Chunks =="
chunked_case "a5_single_bytes"    $'1\r\nA\r\n1\r\nB\r\n1\r\nC\r\n1\r\nD\r\n0\r\n\r\n'
chunked_case "a5_many_10"         $'1\r\n0\r\n1\r\n1\r\n1\r\n2\r\n1\r\n3\r\n1\r\n4\r\n1\r\n5\r\n1\r\n6\r\n1\r\n7\r\n1\r\n8\r\n1\r\n9\r\n0\r\n\r\n'
chunked_case "a5_single_ext"      $'1;x=1\r\nA\r\n1;y=2\r\nB\r\n0\r\n\r\n'
chunked_case "a5_multi_byte_last" $'1\r\nA\r\n3\r\nBCD\r\n0\r\n\r\n'

finish