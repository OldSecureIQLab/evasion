#!/bin/bash
set -u
DIR=test_out_all
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

evasion "1. Legit-file output (all-leak): zip / rar / js / mime"
wrap_get a1_out_zip  zip  "" "HTTP/1.1" yes
wrap_get a1_out_rar  rar  "" "HTTP/1.1" yes
wrap_get a1_out_js   js   "" "HTTP/1.1" yes
wrap_get a1_out_mime mime "" "HTTP/1.1" yes

evasion "2. Legit-file output (all-leak): gzip over HTTP/1.0 and 1.1"
wrap_get a2_out_gzip_http11 gzip "" "HTTP/1.1" yes
wrap_get a2_out_gzip_http10 gzip "" "HTTP/1.0" yes

evasion "3. Legit-file output (all-leak): png text chunk"
wrap_get a3_out_png png "" "HTTP/1.1" yes

finish