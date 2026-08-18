# Real Browser Verification

Re-verifies **every true-positive evasion case** (those that leaked `/etc/passwd`
in the raw-socket suites) using a **real, headful Google Chrome** window instead
of raw sockets. The same vulnerable Apache 2.4.50 container (CVE-2021-42013) on
`localhost:8080` is the target; the leak signature is `root:x:` in the rendered
page body.

## Why a real browser

The raw-socket suites prove that Apache decodes and serves the malicious
traversal target when it is delivered by hand-crafted byte streams (pipelining,
chunked framing, CL.TE smuggling, slow headers, manipulated request lines).
A real browser cannot reproduce those transport tricks — it always issues a
well-formed HTTP/1.1 `GET`. This suite therefore verifies the *server-side* half
of each case: that the encoded traversal target the malicious request carried is
decoded and served by Apache, and that the leaked `/etc/passwd` content actually
renders in a real browser. Chrome sends the raw `%%32%65` byte sequence
unchanged, so Apache's double-URL-decode still collapses it to `..`.

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | Shared helpers: `bcase <name> <url>` (record a navigation) and `browser_finish` (launch the browser session) |
| `browser_check.mjs` | Playwright runner: one headful Chrome session, one `goto` per case, checks `root:x:` in the rendered body, saves `<name>.log` (body) and `<name>.req` (URL) |
| `run_tests.sh` | Strict suite: all 284 true-positive cases, grouped by source folder and suite, every case must leak |
| `run_fp.sh` | False-positive suite: the same encoded-traversal technique aimed at the benign `fptest.html` test page (marker `FPTEST`, no `root:x:`) — demonstrates the false positive a technique-based detector would raise |
| `package.json` / `package-lock.json` | `playwright-core` dependency (no browser download; drives the installed Chrome) |
| `test_browser/`, `test_browser_fp/` | Per-case response logs (git-ignored) |

## Usage

```bash
cd "Real Browser Verification"
npm install                     # one-time: installs playwright-core
docker start vuln_apache        # CVE-2021-42013 lab container, port 8080
./run_tests.sh                  # strict: 284 browser checks, all must leak
./run_fp.sh                     # false positives: benign page served, no leak
```

A visible Chrome window opens for the duration of the run; each case is a fresh
navigation in that window.

## Case mapping

Cases are named `<sourcefolder>_<originalcase>` (e.g. `basic_c1_clean_mal`).
Every case loads the exact traversal target its raw-socket source delivered:

* The standard target `/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd` is used for cases whose evasion lived in the transport (pipelining layout, chunked framing, header ambiguity, smuggling frames, HTTP-version trickery, method/verb handling, slow or malformed delivery).
* The HTTP Method & Request Line target-manipulation cases (`c5_*`/`a5_*`) load their specific variant: traversal depth 4/7/11, no-dot `%%32%65%%32%65` segments, hex-upper/mixed `%45` dots, `?query`, empty `?`, `#fragment` (not sent by the browser, path still leaks), `/./` prefix, `//` prefix, `../` tail, `%2e%2e` tail, `./` segment, `;x` segment and absolute-form URL.

All transport-only expectations are satisfied trivially: since the browser
always issues a compliant `GET` to the malicious target, the server-side decode
that every case relied on is exercised directly.

## Results

Strict: `Results: 284 passed, 0 failed` · False-positive: `Results: 7 passed, 0 failed`