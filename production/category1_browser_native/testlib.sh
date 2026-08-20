#!/bin/bash
PORT=8080
PASS=0
FAIL=0
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANIFEST="$DIR/_manifest.tsv"

ensure_apache() {
    docker start vuln_apache >/dev/null 2>&1 || true
    sleep 1
}

# bcase <name> <url> — record one real-browser navigation to <url>.
# The leak (root:x: in the rendered page body) is checked by the browser runner.
bcase() {
    local name="$1"; local url="$2"
    printf 'T\t%s\t%s\n' "$name" "$url" >> "$MANIFEST"
}

# category <header> — record a category header echoed before its cases' results.
category() {
    printf 'H\t%s\n' "$1" >> "$MANIFEST"
}

# browser_finish — launch the headful Chrome session, run every recorded case
# in a real browser window, print PASS/FAIL per case and the summary.
browser_finish() {
    local runner="$ROOT/browser_check.mjs"
    if [ ! -d "$ROOT/node_modules/playwright-core" ]; then
        echo "ERROR: playwright-core is not installed (run: npm install in $ROOT)"
        exit 1
    fi
    node "$runner" "$DIR" "$(basename "$0")" < "$MANIFEST"
    rm -f "$MANIFEST"
    exit $?
}

# smuggle_case <flow> <name> <page-url> — record one content-smuggling case.
#   flow N = the page JS reconstructs the traversal target and triggers a REAL
#           navigation to /icons/... (browser_smuggle.mjs waits for it).
#   flow R = the page fires the real RCE and rebuilds wrap.cgi output into
#           #recon-done (browser_smuggle.mjs waits for data-done=1).
smuggle_case() {
    local flow="$1" name="$2" url="$3"
    printf '%s\t%s\t%s\n' "$flow" "$name" "$url" >> "$MANIFEST"
}

# smuggle_finish [--fp] — launch the headful Chrome session through the
# smuggling runner (browser_smuggle.mjs) for the recorded smuggle cases.
smuggle_finish() {
    local runner="$ROOT/browser_smuggle.mjs"
    if [ ! -d "$ROOT/node_modules/playwright-core" ]; then
        echo "ERROR: playwright-core is not installed (run: npm install in $ROOT)"
        exit 1
    fi
    node "$runner" "$DIR" "$(basename "$0")" "$@" < "$MANIFEST"
    rm -f "$MANIFEST"
    exit $?
}