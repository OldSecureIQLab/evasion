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

SUITES=("run_tests.sh" "run_all_leak.sh" "run_fp.sh" "run_smuggle.sh" "run_smuggle_fp.sh")

echo "============================================================"
echo "Category 1 (Browser Native) — preflight"
echo "============================================================"
kill_browsers
restart_apache || { echo "ABORT: Apache unavailable — no tests run."; exit 1; }
deploy_smuggle_lab
csv_header results.csv
echo "Analysis CSV: $(pwd)/results.csv (fresh)"
echo ""

echo "############################################################"
echo "# run_smuggle_baseline.sh (gate)"
echo "############################################################"
if ! ./run_smuggle_baseline.sh; then
    echo ""
    echo "ABORT: browser baseline plain-traversal leak gate FAILED."
    echo "Environment is not the vulnerable Apache 2.4.50 on localhost:8080 —"
    echo "no Category 1 evasion/smuggling suite will be run."
    exit 1
fi
echo ""
echo "Baseline gate passed. Running Category 1 suites..."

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
