#!/bin/bash
# Shared preflight helpers for the production Category 1 / Category 2 runners.
#
# kill_browsers  - terminate any running Chrome/Chromium browser instances.
# restart_apache - restart the vulnerable Apache container and wait until it
#                  is reachable on 127.0.0.1:8080.
# csv_header     - write the analysis CSV header line to the given file.

kill_browsers() {
    echo "Killing browser instances (Google Chrome / Chromium)..."
    pkill -f "Google Chrome Helper" 2>/dev/null || true
    pkill -f "Google Chrome" 2>/dev/null || true
    pkill -x "Google Chrome" 2>/dev/null || true
    pkill -x "Chromium" 2>/dev/null || true
    pkill -x "chrome" 2>/dev/null || true
    sleep 1
}

restart_apache() {
    echo "Restarting Apache container (vuln_apache)..."
    docker restart vuln_apache >/dev/null 2>&1 || {
        echo "ERROR: docker restart vuln_apache failed"
        return 1
    }
    for _ in $(seq 1 30); do
        nc -z 127.0.0.1 8080 2>/dev/null && {
            echo "Apache is up on 127.0.0.1:8080"
            return 0
        }
        sleep 1
    done
    echo "ERROR: Apache did not come up on 127.0.0.1:8080 within 30s"
    return 1
}

csv_header() {
    printf 'category,evasion,test_case,suite,src_ip,dst_ip,t_request_sent_utc,t_response_received_utc,pass_fail,reason,evidence\n' > "$1"
}
