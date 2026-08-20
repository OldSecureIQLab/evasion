#!/bin/bash
# Master runner for Category 2 (Raw TCP Required).
#
# GATE: runs the 00_Baseline_Plain_Traversal suite FIRST. If the plain
# single-request traversal does not leak, NO evasion suite is run and the run
# aborts. Only after the baseline succeeds are the 01-09 evasion suites run
# (strict + all-leak + false-positive each).
set -u
cd "$(dirname "$0")"

. ../preflight.sh

SUITES=("run_tests.sh" "run_all_leak.sh" "run_fp.sh")

echo "============================================================"
echo "Category 2 (Raw TCP Required) — preflight"
echo "============================================================"
kill_browsers
restart_apache || { echo "ABORT: Apache unavailable — no tests run."; exit 1; }
csv_header results.csv
echo "Analysis CSV: $(pwd)/results.csv (fresh)"

echo "############################################################"
echo "# 00_Baseline_Plain_Traversal (gate)"
echo "############################################################"
(cd "00_Baseline_Plain_Traversal" && ./run_tests.sh) > baseline.out 2>&1
status=$?
cat baseline.out
if [ $status -ne 0 ]; then
    echo ""
    echo "ABORT: baseline plain-traversal leak gate FAILED (exit $status)."
    echo "Environment is not the vulnerable Apache 2.4.50 on localhost:8080 —"
    echo "no Category 2 evasion suite will be run."
    exit 1
fi
rm -f baseline.out
echo ""
echo "Baseline gate passed. Running Category 2 evasion suites..."

for d in 0[1-9]_*/ 1[0-3]_*/; do
    [ -d "$d" ] || continue
    echo ""
    echo "############################################################"
    echo "# ${d%/}"
    echo "############################################################"
    for s in "${SUITES[@]}"; do
        if [ -x "$d$s" ]; then
            echo ""
            echo "--- $s ---"
            ( cd "$d" && ./"$s" ) 2>&1 | tee "$d.$(basename "$s" .sh).out" | grep -E "Results:|^FAIL"
        fi
    done
done

echo ""
echo "============================================================"
echo "Category 2 (Raw TCP Required) complete."
echo "Per-suite output saved as <evasion>.run_tests.out / .run_all_leak.out / .run_fp.out"
echo "Analysis results saved as results.csv"
echo "============================================================"