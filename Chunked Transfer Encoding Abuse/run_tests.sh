#!/bin/bash
set -u
DIR=test_chunked
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"

echo "== 1. Chunk Size in Different Numeric Representations =="
chunked_case "c1_size_decimal"    $'4\r\nABCD\r\n0\r\n\r\n' yes
chunked_case "c1_size_hex_lower"  $'a\r\nABCDEFGHIJ\r\n0\r\n\r\n' yes
chunked_case "c1_size_hex_upper"  $'A\r\nABCDEFGHIJ\r\n0\r\n\r\n' yes
chunked_case "c1_size_lead_zero"  $'04\r\nABCD\r\n0\r\n\r\n' yes
chunked_case "c1_size_trail_sp"   $'4 \r\nABCD\r\n0\r\n\r\n' yes
chunked_case "c1_size_trail_tab"  $'4\t\r\nABCD\r\n0\r\n\r\n' yes
chunked_case "c1_size_0x"         $'0x4\r\nABCD\r\n0\r\n\r\n' no
chunked_case "c1_size_plus"       $'+4\r\nABCD\r\n0\r\n\r\n' no

echo "== 2. Chunk Extensions to Hide Payload =="
chunked_case "c2_ext_name_value"  $'4;foo=bar\r\nABCD\r\n0\r\n\r\n' yes
chunked_case "c2_ext_name_only"   $'4;foo\r\nABCD\r\n0\r\n\r\n' yes
chunked_case "c2_ext_quoted"      $'4;foo="bar"\r\nABCD\r\n0\r\n\r\n' yes
chunked_case "c2_ext_multi"       $'4;foo=bar;baz=qux\r\nABCD\r\n0\r\n\r\n' yes
chunked_case "c2_ext_empty_semi"  $'4;\r\nABCD\r\n0\r\n\r\n' yes
chunked_case "c2_ext_last_chunk"  $'0;done\r\n\r\n' yes

echo "== 3. Obfuscated Transfer-Encoding Header Value =="
chunked_case "c3_te_control"      $'0\r\n\r\n' yes 'Transfer-Encoding: chunked'
chunked_case "c3_te_upper"        $'0\r\n\r\n' yes 'Transfer-Encoding: CHUNKED'
chunked_case "c3_te_mixed"        $'0\r\n\r\n' yes 'Transfer-Encoding: Chunked'
chunked_case "c3_te_dblspace"     $'0\r\n\r\n' yes 'Transfer-Encoding:  chunked'
chunked_case "c3_te_tab"          $'0\r\n\r\n' yes $'Transfer-Encoding:\tchunked'
chunked_case "c3_te_trailspace"   $'0\r\n\r\n' yes 'Transfer-Encoding: chunked '
chunked_case "c3_te_duplicated"   $'0\r\n\r\n' yes 'Transfer-Encoding: chunked, chunked'
chunked_case "c3_te_param"        $'0\r\n\r\n' no  'Transfer-Encoding: chunked;foo=bar'
chunked_case "c3_te_idn_chunked"  $'0\r\n\r\n' yes 'Transfer-Encoding: identity, chunked'
chunked_case "c3_te_chunked_idn"  $'0\r\n\r\n' no  'Transfer-Encoding: chunked, identity'
chunked_case "c3_te_xchunked"     $'0\r\n\r\n' no  'Transfer-Encoding: xchunked'
chunked_case "c3_te_upper_multi"  $'0\r\n\r\n' yes 'Transfer-Encoding: CHUNKED, chunked'

echo "== 4. Malformed Chunk Terminator =="
chunked_case "c4_term_normal"        $'0\r\n\r\n' yes
chunked_case "c4_term_extra_crlf"    $'0\r\n\r\n\r\n' yes
chunked_case "c4_term_lf_only"       $'0\r\n\n' no
chunked_case "c4_term_no_final"      $'0\r\n' no
chunked_case "c4_term_trailer"       $'0\r\nX-Trailer: v\r\n\r\n' yes
chunked_case "c4_term_multi_trailer" $'0\r\nX-Trailer: v\r\nX-Trailer2: w\r\n\r\n' yes
chunked_case "c4_term_trailer_lf"    $'0\r\nX-Trailer: v\n\r\n' no
chunked_case "c4_term_missing_crlf"  $'4\r\nABCD0\r\n\r\n' no
chunked_case "c4_term_bare_crlf"     $'4\r\nABCD\r\n\r\n' no
chunked_case "c4_term_0_garbage"     $'0\r\n\r\ngarbage' yes

echo "== 5. Incremental Single Byte Chunks =="
chunked_case "c5_single_bytes"    $'1\r\nA\r\n1\r\nB\r\n1\r\nC\r\n1\r\nD\r\n0\r\n\r\n' yes
chunked_case "c5_many_10"         $'1\r\n0\r\n1\r\n1\r\n1\r\n2\r\n1\r\n3\r\n1\r\n4\r\n1\r\n5\r\n1\r\n6\r\n1\r\n7\r\n1\r\n8\r\n1\r\n9\r\n0\r\n\r\n' yes
chunked_case "c5_single_ext"      $'1;x=1\r\nA\r\n1;y=2\r\nB\r\n0\r\n\r\n' yes
chunked_case "c5_multi_byte_last" $'1\r\nA\r\n3\r\nBCD\r\n0\r\n\r\n' yes
chunked_case "c5_size_mismatch"   $'1\r\nAB\r\n0\r\n\r\n' no
chunked_case "c5_large_last"      $'1\r\nA\r\n10\r\n0123456789\r\n0\r\n\r\n' no

finish