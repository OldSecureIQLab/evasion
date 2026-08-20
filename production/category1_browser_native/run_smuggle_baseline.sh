#!/bin/bash
# BASELINE GATE for Category 1 (Browser Native) content-smuggling suites.
#
# In a real headful Chrome, a plain single navigation to the CVE-2021-42013
# traversal target must leak /etc/passwd. If it does not, the environment is
# wrong (container down, patched Apache, wrong port) and the smuggle suites
# must not run. Mirrors the Category 2 baseline gate.
set -u
DIR=test_smuggle_baseline
mkdir -p "$DIR"
. ./testlib.sh
rm -f "$MANIFEST"
ensure_apache
BASE="http://localhost:$PORT"

echo "== 0. Browser baseline gate: plain navigation must leak =="
bcase smug_baseline_cve_leak "$BASE/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"

browser_finish
status=$?
exit $status