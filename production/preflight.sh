#!/bin/bash
# Shared preflight helpers for the production Category 1 / Category 2 runners.
#
# kill_browsers  - terminate Playwright-spawned test browser instances (Chrome
#                  / Chromium launched with a temporary profile and the CDP
#                  pipe), leaving any personal browser sessions untouched.
# restart_apache - restart the vulnerable Apache container and wait until it
#                  is reachable on 127.0.0.1:8080.
# csv_header     - write the analysis CSV header line to the given file.

kill_browsers() {
    echo "Killing test browser instances (Playwright-spawned Chrome / Chromium)..."
    pkill -f -- "--remote-debugging-pipe" 2>/dev/null || true
    pkill -f -- "playwright_chromiumprofile" 2>/dev/null || true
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

# ---------------------------------------------------------------------------
# Category 1 content-smuggling deliverer helpers.
#
# SMUGGLE_MODE  attacker   (default) — pages are served by the local deliverer
#                                     on 127.0.0.1:8090 (attacker origin).
#               sameorigin          — pages + wrap.cgi are copied into the
#                                     Apache container htdocs/cgi-bin and served
#                                     from localhost:8080.
# ---------------------------------------------------------------------------
SMUGGLE_MODE="${SMUGGLE_MODE:-attacker}"
DELIVERER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/category1_browser_native/deliverer" && pwd)"
DELIVERER_PID=""

# deploy_smuggle_lab — copy wrap.cgi into the container so /cgi-bin/wrap.cgi
# serves wrapped output; in sameorigin mode also copy the generated pages into
# htdocs/smuggle/ (TP) and htdocs/smuggle_fp/ (FP).
deploy_smuggle_lab() {
    echo "Deploying smuggle lab artifacts into vuln_apache..."
    docker cp "$DELIVERER_DIR/wrap.cgi" vuln_apache:/usr/local/apache2/cgi-bin/wrap.cgi
    docker exec vuln_apache chmod 755 /usr/local/apache2/cgi-bin/wrap.cgi
    if [ "$SMUGGLE_MODE" = "sameorigin" ]; then
        docker exec vuln_apache sh -c 'rm -rf /usr/local/apache2/htdocs/smuggle /usr/local/apache2/htdocs/smuggle_fp && mkdir -p /usr/local/apache2/htdocs/smuggle /usr/local/apache2/htdocs/smuggle_fp'
        docker cp "$DELIVERER_DIR/pages/." vuln_apache:/usr/local/apache2/htdocs/smuggle/
        docker cp "$DELIVERER_DIR/pages/fp/." vuln_apache:/usr/local/apache2/htdocs/smuggle_fp/
        echo "  pages copied to htdocs/smuggle and htdocs/smuggle_fp (same-origin mode)"
    fi
    nc -z 127.0.0.1 8080 2>/dev/null || restart_apache
}

# start_deliverer — launch the attacker-origin smuggle page server on :8090.
start_deliverer() {
    if [ "$SMUGGLE_MODE" != "attacker" ]; then
        echo "SMUGGLE_MODE=$SMUGGLE_MODE — no local deliverer needed"
        return 0
    fi
    if nc -z 127.0.0.1 8090 2>/dev/null; then
        echo "Deliverer already listening on 127.0.0.1:8090"
        return 0
    fi
    echo "Starting smuggle deliverer on 127.0.0.1:8090..."
    python3 "$DELIVERER_DIR/smuggle_server.py" 8090 > /tmp/smuggle_deliverer.log 2>&1 &
    DELIVERER_PID=$!
    for _ in $(seq 1 10); do
        nc -z 127.0.0.1 8090 2>/dev/null && { echo "Deliverer is up on :8090"; return 0; }
        sleep 1
    done
    echo "ERROR: deliverer did not come up on :8090"
    return 1
}

# stop_deliverer — terminate the attacker-origin deliverer (if we started it).
stop_deliverer() {
    if [ -n "$DELIVERER_PID" ] && kill -0 "$DELIVERER_PID" 2>/dev/null; then
        kill "$DELIVERER_PID" 2>/dev/null || true
        wait "$DELIVERER_PID" 2>/dev/null || true
        echo "Stopped smuggle deliverer (pid $DELIVERER_PID)"
    fi
}

# smuggle_base — echo the base URL the smuggle pages are served from.
smuggle_base() {
    if [ "$SMUGGLE_MODE" = "sameorigin" ]; then
        echo "http://localhost:8080/smuggle"
    else
        echo "http://localhost:8090"
    fi
}

# smuggle_fp_base — echo the base URL the smuggle FP (benign) pages are served
# from. In attacker mode the FP pages live under /fp/ on the deliverer; in
# same-origin mode under /smuggle_fp/.
smuggle_fp_base() {
    if [ "$SMUGGLE_MODE" = "sameorigin" ]; then
        echo "http://localhost:8080/smuggle_fp"
    else
        echo "http://localhost:8090/fp"
    fi
}
