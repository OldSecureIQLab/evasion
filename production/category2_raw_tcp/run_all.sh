#!/bin/bash
# Master runner for Category 2 (Raw TCP Required).
# Runs strict + all-leak + false-positive suites in every evasion subfolder,
# reports per-suite PASS/FAIL and saves per-suite summaries.
set -u
cd "$(dirname "$0")"

SUITES=("run_tests.sh" "run_all_leak.sh" "run_fp.sh")

for d in 0*_*/; do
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
echo "Full per-suite output saved as <evasion>.run_tests.out / .run_all_leak.out / .run_fp.out"
echo "============================================================"