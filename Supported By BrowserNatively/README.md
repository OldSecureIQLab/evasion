# Supported By BrowserNatively

Re-verifies the evasion cases a **real headful Google Chrome** dispatches
**verbatim** — where the evasion technique *is* the request target itself, so
the browser reproduces the exact raw-socket request and Apache still serves
`/etc/passwd` (CVE-2021-42013 on the vulnerable Apache 2.4.50 container,
`localhost:8080`). These are the cases that are **not** transport-only: unlike
pipelining, chunked framing, CL.TE smuggling, slow delivery or hand-written
request lines (which a compliant browser cannot emit), the browser sends these
traversal-target variants byte-for-byte.

## Why these cases

The raw-socket suites proved each technique over hand-crafted TCP byte streams.
This suite confirms the same cases leak in a **real browser** — so they are not
"raw TCP only". Chrome transmits the `%%32%65` bytes literally; Apache's
double-decode (the CVE-2021-42013 flaw) collapses each segment to `..`, and the
leak renders in the page body (`root:x:` present).

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | Shared helpers: `bcase <name> <url>` (record a navigation) and `browser_finish` (launch the headful Chrome session) |
| `browser_check.mjs` | Playwright runner: one headful Chrome window, one `goto` per case, checks `root:x:` in the rendered body, saves `<name>.log` (body) and `<name>.req` (URL) |
| `run_tests.sh` | Strict suite: 16 cases, every case must leak |
| `run_all_leak.sh` | All-leak suite: 15 cases, every case must leak |
| `run_fp.sh` | False-positive suite: the same technique aimed at the benign `fptest.html` page (marker `FPTEST`, no `root:x:`) — no leak expected |
| `package.json` / `package-lock.json` | `playwright-core` dependency (no browser download; drives the installed Chrome) |
| `test_browser/`, `test_browser_all/`, `test_browser_fp/` | Per-case response logs (git-ignored) |

## Usage

```bash
cd "Supported By BrowserNatively"
npm install                     # one-time: installs playwright-core
docker start vuln_apache        # CVE-2021-42013 lab container, port 8080
./run_tests.sh                  # strict: 16 browser checks, all must leak
./run_all_leak.sh               # all-leak: 15 browser checks, all must leak
./run_fp.sh                     # false positives: benign page served, no leak
```

A visible Chrome window opens for the duration of each run; every case is a
fresh navigation in that window.

## Case mapping

Each case loads the exact traversal target its raw-socket source delivered:

* Standard target (7 encoded segments):
  `/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd`
* **Traversal depth** — `_depth_4` (4 segments), `_depth_7` (7), `_depth_11` (11)
* **Segment encoding** — `_nodot` (`%%32%65%%32%65` segments), `_hex_upper`
  (`%45` dots), `_hex_mixed` (mixed-case `%65`/`%45`)
* **Query / fragment** — `?x=1`, empty `?`, `#x` (fragment stripped client-side;
  the plain traversal is sent and still leaks)
* **Path prefix / segment forms** — `/./` prefix, `//` prefix, `../` tail,
  `%2e%2e` tail, `./` segment
* **Absolute-form** — full `http://host/...` URL
* **Semicolon path-parameter** — `.%%32%65;x` segment
* **Chained query-target** — `?x=1` variant of the Chained suite target

## Results

Strict: `Results: 16 passed, 0 failed` · All-leak: `Results: 15 passed, 0 failed`
· False-positive: `Results: 7 passed, 0 failed`