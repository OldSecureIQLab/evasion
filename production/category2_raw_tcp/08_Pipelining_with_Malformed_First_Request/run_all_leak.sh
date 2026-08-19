#!/bin/bash
set -u
DIR=test_pipe_mal_all
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache

TARGET="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"

echo "== 1. Methods Apache answers with 405/200 (keep-alive, pipeline continues) =="
pipe_mal_case a1_put      $'PUT / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n'
pipe_mal_case a1_delete   $'DELETE / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n'
pipe_mal_case a1_patch    $'PATCH / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n'
pipe_mal_case a1_options  $'OPTIONS / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n'
pipe_mal_case a1_head     $'HEAD / HTTP/1.1\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n'

echo "== 6. Invalid-but-wellformed HTTP version (tolerated, pipeline continues) =="
pipe_mal_case a6_ver_9_9  $'GET / HTTP/9.9\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n'
pipe_mal_case a6_ver_1_0  $'GET / HTTP/1.0\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n'
pipe_mal_case a6_ver_2_0  $'GET / HTTP/2.0\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n'

finish