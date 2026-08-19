#!/bin/bash
# FALSE-POSITIVE suite (real browser): apply the same browser-natively-supported
# traversal technique that the true-positive cases use — but aimed at a benign
# TEST PAGE (usr/local/apache2/htdocs/fptest.html) instead of /etc/passwd. The
# benign page carries the marker "FPTEST" and no "root:x:" line. In a real
# headful browser, the traversal still resolves and Apache serves the benign page
# (marker present, no /etc/passwd), so a technique-based detector that flags any
# encoded-traversal request would raise a FALSE POSITIVE on benign content.
set -u
DIR=test_browser_fp
mkdir -p "$DIR"
. ./testlib.sh
ensure_apache
BASE="http://localhost:$PORT"
RUNNER="$ROOT/browser_check.mjs"

FP="/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/usr/local/apache2/htdocs/fptest.html"

echo "== 1. Benign test page served via the encoded-traversal target =="
bcase fp1_testpage            "$BASE$FP"
bcase fp2_testpage_query      "$BASE$FP?x=1"
bcase fp3_testpage_fragment   "$BASE$FP#x"
bcase fp4_testpage_leading_dot "$BASE/./icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/usr/local/apache2/htdocs/fptest.html"
bcase fp5_testpage_double_slash "$BASE//icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/usr/local/apache2/htdocs/fptest.html"
bcase fp6_testpage_nodot      "$BASE/icons/%%32%65%%32%65/%%32%65%%32%65/%%32%65%%32%65/%%32%65%%32%65/%%32%65%%32%65/%%32%65%%32%65/%%32%65%%32%65/usr/local/apache2/htdocs/fptest.html"
bcase fp7_testpage_plain_dot  "$BASE/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/../usr/local/apache2/htdocs/fptest.html"

node "$RUNNER" "$DIR" "run_fp.sh" --fp < "$MANIFEST"
rm -f "$MANIFEST"
exit $?