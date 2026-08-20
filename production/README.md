# Production — CVE-2021-42013 Evasion Test Suite

Production-ready organization of all evasion test cases against the vulnerable
Apache 2.4.50 container (CVE-2021-42013 path traversal, `localhost:8080`),
split into the two categories defined in `BROWSER_NATIVE_VS_RAW_TCP.md`:

| Category | Folder | Cases | Transport |
|---|---|---|---|
| **1. Natively supported by a real browser** | `category1_browser_native/` | 31 true positives + 7 false positives (browser-native) **plus 30 + 30 content-smuggling** | Real **headful Chrome** via Playwright |
| **2. Require raw TCP** | `category2_raw_tcp/` | 253 true positives + 41 false positives | Raw `nc` byte streams (per evasion suite) |

## Structure

```
production/
├── README.md                          <- this file
├── preflight.sh                       <- shared: kill browsers + restart Apache + CSV header
├── category1_browser_native/          <- Category 1: headful-browser harness
│   ├── README.md                      <- evasion docs (name / cases / application / verification)
│   ├── testlib.sh                     <- bcase + browser_finish helpers
│   ├── browser_check.mjs              <- Playwright runner (real Chrome, fresh incognito context per case)
│   ├── run_all.sh                     <- master runner (preflight + baseline gate + strict + all-leak + fp + smuggle)
│   ├── run_tests.sh                   <- strict: 16 cases, every case must leak
│   ├── run_all_leak.sh                <- all-leak: 15 cases, every case must leak
│   ├── run_fp.sh                      <- false positives: 7 benign-page checks
│   ├── run_smuggle.sh                 <- content-smuggling TP: 30 cases (5 techniques), all must leak
│   ├── run_smuggle_fp.sh              <- content-smuggling FP: 30 benign mirrors
│   ├── run_smuggle_baseline.sh        <- browser baseline gate (plain navigation must leak)
│   ├── browser_smuggle.mjs            <- Playwright runner for N/R smuggle flows
│   └── deliverer/                     <- smuggle page generator + attacker server + wrap.cgi
└── category2_raw_tcp/
    ├── README.md                      <- evasion docs for all 9 raw-TCP groups
    ├── netlib.sh                      <- instrumented TCP sender + CSV/analysis layer
    ├── run_all.sh                     <- preflight + baseline gate + master runner (strict + all-leak + fp, all groups)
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
./run_all.sh                # preflight + baseline gate + strict + all-leak + fp + content-smuggling suites
                            # (SMUGGLE_MODE=attacker|sameorigin, default attacker)

# Category 2 (raw TCP)
cd production/category2_raw_tcp
./run_all.sh            # preflight + baseline leak gate first, then every suite in every evasion group
```

Every `run_all.sh` first **kills any leftover Playwright-spawned test browser
instances** (personal browser sessions are left untouched) and **restarts the
vulnerable Apache container** (`docker restart vuln_apache`, waiting until
`127.0.0.1:8080` answers). Category 1 additionally runs **every test case in a
fresh incognito browser context**, so the browser cache is cleared before each
request.

## Analysis results (CSV)

Each runner writes `results.csv` in its category folder (one row per test case,
11 columns):

```
category,evasion,test_case,suite,src_ip,dst_ip,t_request_sent_utc,t_response_received_utc,pass_fail,reason,evidence
```

- `src_ip` — source IP of the request (client socket / browser client)
- `dst_ip` — destination IP of the response peer (the target server)
- `t_request_sent_utc` / `t_response_received_utc` — UTC timestamps (ISO 8601)
- `pass_fail` — `PASS` / `FAIL`
- `reason` — why it passed/failed (leak/no-leak evidence)
- `evidence` — path to the captured response `.log` for the case

`results.csv` is regenerated fresh on each full run and is git-ignored.
Per-case `.req` (request) and `.log` (response) evidence stay in the suite's
`test_*` directory for inspection.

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