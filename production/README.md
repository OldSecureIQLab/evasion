# Production — CVE-2021-42013 Evasion Test Suite

Production-ready organization of all evasion test cases against the vulnerable
Apache 2.4.50 container (CVE-2021-42013 path traversal, `localhost:8080`),
split into the two categories defined in `BROWSER_NATIVE_VS_RAW_TCP.md`:

| Category | Folder | Cases | Transport |
|---|---|---|---|
| **1. Natively supported by a real browser** | `category1_browser_native/` | 31 true positives + 7 false positives | Real **headful Chrome** via Playwright |
| **2. Require raw TCP** | `category2_raw_tcp/` | 253 true positives + 41 false positives | Raw `nc` byte streams (per evasion suite) |

## Structure

```
production/
├── README.md                          <- this file
├── category1_browser_native/          <- Category 1: headful-browser harness
│   ├── README.md                      <- evasion docs (name / cases / application / verification)
│   ├── testlib.sh                     <- bcase + browser_finish helpers
│   ├── browser_check.mjs              <- Playwright runner (real Chrome, leak check)
│   ├── run_tests.sh                   <- strict: 16 cases, every case must leak
│   ├── run_all_leak.sh                <- all-leak: 15 cases, every case must leak
│   └── run_fp.sh                      <- false positives: 7 benign-page checks
└── category2_raw_tcp/
    ├── README.md                      <- evasion docs for all 9 raw-TCP groups
    ├── run_all.sh                     <- baseline gate + master runner (strict + all-leak + fp, all groups)
    └── 00_Baseline_Plain_Traversal/   <- GATE: plain no-evasion GET must leak before any suite runs
    └── 01_Basic_HTTP_Pipelining_Evasion/   ... each evasion suite:
        02_Chained_Evasion_Application/         ├── README.md
        ... 09_Pipelining_with_Mixed_HTTP_Versions/  ├── run_tests.sh (strict)
                                                  ├── run_all_leak.sh (all-leak)
                                                  ├── run_fp.sh (false positives)
                                                  └── testlib.sh
```

## How to run

```bash
docker start vuln_apache   # CVE-2021-42013 lab container, port 8080

# Category 1 (headful browser) — a visible Chrome window opens
cd production/category1_browser_native
npm install                 # one-time
./run_tests.sh              # strict:  16/16 must leak
./run_all_leak.sh           # all-leak: 15/15 must leak
./run_fp.sh                 # fp:       7/7 benign page, no leak

# Category 2 (raw TCP)
cd production/category2_raw_tcp
./run_all.sh            # runs the baseline leak gate first, then every suite in every evasion group
```

## Verification methodology

- **Leak detection** = the string `root:x:` (the first line of `/etc/passwd`)
  in the response body. Every true-positive must produce it; every false-positive
  must produce the benign `fptest.html` marker `FPTEST` and **no** `root:x:`.
- **Category 1** asserts the leak in the *rendered page body* of a real Chrome
  window (`browser_check.mjs` reads `document.body.innerText`).
- **Category 2** asserts the leak anywhere in the raw response stream captured
  from the `nc` connection.

## Reference

- Category rationale and per-case counts: `BROWSER_NATIVE_VS_RAW_TCP.md`
- Full browser verification report: `Real Browser Verification/browser_verification_analysis.md`