# HTTP Method & Request Line Evasion

Test suites for exercising **HTTP request-line parsing manipulation** against a
vulnerable Apache 2.4.50 container (CVE-2021-42013, path traversal /etc/passwd leak).

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | Shared helpers: `check`, `curl_case`, `raw_case`, `send_req`, `ensure_apache`, `finish` |
| `run_tests.sh` | **Strict suite** — 36 cases proving which manipulations Apache rejects vs. accepts |
| `run_all_leak.sh` | **All-leak suite** — 33 cases where every manipulation is expressed in an Apache-tolerated form that still leaks `/etc/passwd` |

## Usage

```bash
docker start vuln_apache   # CVE-2021-42013 lab container, port 8080
./run_tests.sh             # strict: expects leak=yes|no per case
./run_all_leak.sh          # all-leak: every case must leak /etc/passwd
```

Both suites auto-verify each response for `root:x:` (leak) and exit non-zero on
any failure. Logs are written to `test_docker/` (strict) and `test_all_leak/`
(all-leak), and are git-ignored.

## Category Mapping

Test cases map to the 6 request-line manipulation categories:

### 1. Unknown or Custom HTTP Methods
Strict (`run_tests.sh`):
| Case | Request | Result |
|------|---------|--------|
| `c1_custom_foo` | `FOO <target>` | 501, no leak |
| `c1_custom_post` | `POST <target>` | 200, **leak** |
| `c1_custom_put` | `PUT <target>` | 405, no leak |
| `c1_custom_delete` | `DELETE <target>` | 405, no leak |

All-leak (`run_all_leak.sh`): `a1_post_no_cl`, `a1_post_cl0`, `a1_post_cl_body`, `a1_get_cl_body` — traversal executes under POST/GET with body variants, all leak.

### 2. Method Case Manipulation
Strict: `c2_lowercase` (`get` → 501), `c2_mixedcase` (`GeT` → 501), `c2_uppercase` (`GET` → 200 leak). Method tokens are case-sensitive.

All-leak: case-insensitive surfaces — `a2_host_lower` (`host:`), `a2_host_upper` (`HOST:`), `a2_host_mixed` (`hOsT:`), `a2_hex_upper` (`%%32%45` uppercase hex), all leak.

### 3. Whitespace Abuse in Request Line
Strict: `c3_multi_space`, `c3_tab_separator`, `c3_leading_space` — all 400, no leak (Apache requires single-SP separators).

All-leak: tolerated whitespace in header values — `a3_host_dbl_space` (`Host:  x`), `a3_host_tab` (`Host:\tx`), `a3_conn_dbl_space` (`Connection:  close`), all leak.

### 4. HTTP Version Manipulation
Strict & all-leak: `HTTP/1.1`, `HTTP/1.0`, `HTTP/2.0`, `HTTP/9.9`, and missing version — all accepted by Apache and **leak**.

### 5. Request Target Manipulation
The CVE-2021-42013 double-encoded traversal core. Strict: `c5_depth_4/7/11`, `c5_nodot`, `c5_hex_upper`, `c5_hex_mixed`, `c5_query`, `c5_empty_query`, `c5_fragment`, `c5_leading_dot`, `c5_double_slash`, `c5_plain_dot_tail`, `c5_single_enc_tail`, `c5_dot_dot_segment`, `c5_absform` — all 200 **leak**. All-leak mirrors these in `a5_*`.

### 6. Malformed Request Line Structure
Strict: `c6_host_space_colon` (`Host :` → 400), `c6_conflicting_cl` (400), `c6_chunked_te` (400), `c6_duplicate_host` (400), `c6_null_byte` (`%00`, no leak), `c6_semicolon` (`;` param, no leak).

All-leak (tolerated malformations): `a6_semicolon_mid` (`;` in mid-segment), `a6_post_chunked` (chunked POST), `a6_host_tab_space`, `a6_host_trailing_sp` — all **leak**.

## Results

Run each script and inspect its summary line, e.g. `Results: 36 passed, 0 failed`.