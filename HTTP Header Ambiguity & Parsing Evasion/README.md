# HTTP Header Ambiguity & Parsing Evasion

Tests exercising **HTTP header parsing ambiguity** against a vulnerable
Apache 2.4.50 container (CVE-2021-42013 path traversal). Every request targets
the double-encoded traversal path; verification detects a `/etc/passwd` leak.

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | Shared helpers (same library as the "HTTP Method & Request Line Evasion" suite) |
| `run_tests.sh` | Strict suite: 21 cases mapped to 7 header-ambiguity categories (leak=yes/no assertions) |
| `run_all_leak.sh` | All-leak suite: 19 cases where every header manipulation is in an Apache-tolerated form that leaks `/etc/passwd` |
| `test_headers/`, `test_headers_all/` | Per-case response logs (git-ignored) |

## Usage

```bash
docker start vuln_apache   # CVE-2021-42013 lab container, port 8080
./run_tests.sh             # strict: asserts leak=yes|no per case
./run_all_leak.sh          # all-leak: every case must leak /etc/passwd
```

## Category Mapping

### 1. Duplicate Content-Length headers with different values
`h1_dup_cl_diff_post`, `h1_dup_cl_diff_get`, `h1_dup_cl_same_get`
→ Apache rejects any duplicated `Content-Length` (even identical values) with **400, no leak**.

### 2. Content-Length + Transfer-Encoding both present (CL.TE / TE.CL)
`h2_cl_te_post`, `h2_te_cl_post`, `h2_cl_te_get`, `h2_te_only_post`
→ Apache honors `Transfer-Encoding` over `Content-Length` and serves the file — **leak**.
This is the classic request-smuggling primitive (CL.TE backend behavior).

### 3. Header name case manipulation
`h3_cl_lower` (`content-length:`), `h3_cl_upper` (`CONTENT-LENGTH:`),
`h3_cl_mixed` (`Content-LENGTH:`), `h3_te_lower` (`transfer-encoding:`)
→ header names are case-insensitive — all **leak**.

### 4. Whitespace in header names
`h4_space_before_colon` (`Content-Length : 0`), `h4_tab_before_colon`
(`Content-Length\t: 0`), `h4_te_space_before_colon` (`Transfer-Encoding : chunked`)
→ **400, no leak** (whitespace before the colon breaks parsing).
`h4_cl_value_dblspace` (`Content-Length:  0`) → whitespace *in the value* is
tolerated — **leak**.

### 5. Invalid line folding (obsolete LWS continuation, RFC 2616, forbidden by RFC 9112)
`h5_folded_host` (`Host: localhost` + ` :8080` continuation),
`h5_folded_cl` (`Content-Length: 0` + ` 4` continuation)
→ **400, no leak**.

### 6. Bare LF instead of CRLF as line terminator
`h6_bare_lf_all` (LF everywhere), `h6_bare_lf_headers` (CRLF request line, LF headers)
→ **400, no leak** (Apache requires CRLF).

### 7. Null bytes / control characters embedded in header values
`h7_null_host` (`Host: ...\x00x`), `h7_ctrl_char` (`X-Test: a\x01b`)
→ **400, no leak**.

## Results

Strict: `Results: 21 passed, 0 failed` · All-leak: `Results: 19 passed, 0 failed`

## All-leak Suite (`run_all_leak.sh`)

Every case is re-expressed in an Apache-tolerated form that leaks `/etc/passwd`.
Categories where Apache offers no tolerated form (duplicate `Content-Length`,
invalid folding, bare LF, control chars) are covered only in the strict suite.

| # | Category | Tolerated leaking form |
|---|----------|------------------------|
| 1 | Duplicate headers | dup `Connection` / dup `Transfer-Encoding` / dup `X-` — leak |
| 2 | CL + TE both present | CL+TE, TE+CL, GET, obfuscated/uppercase TE — leak |
| 3 | Header name case | `content-length` / `CONTENT-LENGTH` / `Content-LENGTH` / `transfer-encoding` / `Transfer-ENCODING` — leak |
| 4 | Whitespace in header values | `Content-Length:  0`, `Content-Length:\t0`, trailing space, `Transfer-Encoding:  chunked`, `Host:  x`, `Host:\tx` — leak |