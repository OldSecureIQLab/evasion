#!/bin/bash
# Master runner for Category 1 (Browser Native).
#
# Preflight: kills any browser instances and restarts the vulnerable Apache
# container. Each test case runs in a FRESH incognito context (browser cache
# cleared per test run). Every case's source/destination IPs, UTC send/receive
# timestamps, pass/fail, reason and evidence are recorded in results.csv.
set -u
cd "$(dirname "$0")"

. ../preflight.sh

SUITES=("run_tests.sh" "run_all_leak.sh" "run_fp.sh")

echo "============================================================"
echo "Category 1 (Browser Native) — preflight"
echo "============================================================"
kill_browsers
restart_apache || { echo "ABORT: Apache unavailable — no tests run."; exit 1; }
csv_header results.csv
echo "Analysis CSV: $(pwd)/results.csv (fresh)"
echo ""

for s in "${SUITES[@]}"; do
    if [ -x "$s" ]; then
        echo "############################################################"
        echo "# $s"
        echo "############################################################"
        ./"$s"
        echo ""
    fi
done

echo "============================================================"
echo "Category 1 (Browser Native) complete."
echo "Analysis results saved as results.csv"
echo "============================================================"
