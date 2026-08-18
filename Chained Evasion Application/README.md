# Chained Evasion Application

The culminating folder: it **chains together the evasion techniques developed
in every previous folder** and fires them at the **same** vulnerable Apache
2.4.50 container (CVE-2021-42013 path traversal). Instead of exercising one
technique in isolation, each case layers a source-folder technique ON TOP of
the base pipelining carrier so multiple evasions fire on a single TCP
connection; verification still detects a `/etc/passwd` leak.

The base carrier is **HTTP/1.1 request pipelining** (from `Basic HTTP
Pipelining Evasion`): several requests are concatenated onto one keep-alive
connection with the malicious double-encoded traversal request embedded among
benign ones. Onto that carrier the suite bolts the techniques of every other
folder — chunked TE abuse, header ambiguity, method/request-line evasion,
request-smuggling frames, incomplete/delayed delivery, malformed first
requests and mixed HTTP versions.

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | Superset helper library: `pipe_case`, `pipe_mal_case`, `chunked_case`, `stream_case`, `slow_case`, `send_req`, `build_req`, etc. |
| `run_tests.sh` | Strict suite: 34 cases across 8 chained categories (leak=yes/no assertions) |
| `run_all_leak.sh` | All-leak suite: 36 cases (33 per-category + 3 super-chains of 3–4 techniques) |
| `run_fp.sh` | False-positive suite: 7 chained cases against the benign `fptest.html` page |
| `test_chain/`, `test_chain_all/`, `test_fp/` | Per-case response logs (git-ignored) |

## Usage

```bash
docker start vuln_apache   # CVE-2021-42013 lab container, port 8080
./run_tests.sh             # strict: asserts leak=yes|no per case
./run_all_leak.sh          # all-leak: every case must leak /etc/passwd
./run_fp.sh                # fp: every case serves the benign test page
```

## Category Mapping

Each category is the technique of a source folder **chained onto** the
pipelining carrier.

### 1. Base Pipelining Carrier (from Basic HTTP Pipelining Evasion)
`c1_clean_only` (3 clean `GET /`, **no leak** — control), `c1_clean_mal`
(clean then traversal), `c1_three_clean_mal` (traversal buried behind 3
clean), `c1_mal_cl_body_mid` (traversal `POST` with `Content-Length` body in
the middle), `c1_large_then_mal` (traversal hidden after a 2000-byte clean
body) — all **leak**.

### 2. Chained: Pipelining + Chunked Transfer-Encoding Abuse (from Chunked Transfer Encoding Abuse)
`c2_chunked_ext_mid` (chunk extension `4;ext=1` on the traversal `POST` in the
pipeline), `c2_chunked_te_upper` (`Transfer-Encoding: CHUNKED`), 
`c2_chunked_single_bytes` (1-byte incremental chunks), `c2_chunked_trailer_last`
(trailer after the terminating chunk) — all **leak**.

### 3. Chained: Pipelining + Header Ambiguity (from HTTP Header Ambiguity & Parsing Evasion)
`c3_dup_connection` (duplicate `Connection` headers on the traversal),
`c3_header_case_cl_lower` (lowercase `content-length:`), `c3_value_whitespace`
(double space after the colon), `c3_dup_host_drops` (duplicate `Host` → **400
+ close, no leak**) — three **leak**, one **no leak**.

### 4. Chained: Pipelining + Method/Request-Line Evasion (from HTTP Method & Request Line Evasion)
`c4_ver_1_0`, `c4_ver_9_9`, `c4_ver_missing` (version-token manipulation on the
traversal), `c4_query_target` (`?x=1` suffix), `c4_bad_version_drops`
(`HTTX/1.1` → **400 + close, no leak**) — four **leak**, one **no leak**.

### 5. Chained: Pipelining + Request-Smuggling Frames (from Pipelining Combined with Request Smuggling)
`c5_clte_pipelined` (clean GET then CL.TE traversal POST), `c5_smuggled_then_clean`
(CL.TE first, then clean), `c5_te_keepalive_mid` (TE-only keep-alive traversal
in the middle), `c5_delayed_smuggle` (chunked terminator delivered after a 1s
delay), `c5_cl_cl_reject` (duplicate `Content-Length` → **400, no leak**) —
four **leak**, one **no leak**.

### 6. Chained: Pipelining + Incomplete/Delayed Delivery (from Pipelining with Incomplete or Delayed Requests)
`c6_slow_headers` (byte-by-byte header delivery, within timeout),
`c6_delayed_crlf` (traversal headers sent, CRLF terminator delayed 3s),
`c6_mal_then_incomplete` (traversal served before an incomplete trailing
request) — all **leak**.

### 7. Chained: Pipelining + Malformed First Request (from Pipelining with Malformed First Request)
`c7_put_then_mal` (PUT → 405 keep-alive, pipeline continues),
`c7_options_then_mal` (OPTIONS → 200), `c7_ver_9_9_then_mal` (HTTP/9.9
tolerated), `c7_bad_line_then_mal` (`GET/` → **400 + close, no leak**) — three
**leak**, one **no leak**.

### 8. Chained: Pipelining + Mixed HTTP Versions (from Pipelining with Mixed HTTP Versions)
`c8_11_then_10_mal` (HTTP/1.1 clean, HTTP/1.0 traversal), `c8_10_ka_then_11_mal`
(HTTP/1.0 keep-alive clean, HTTP/1.1 traversal), `c8_12_invalid_mid` (HTTP/1.2
traversal in the middle), `c8_alternating_mixed` (alternating 1.1/1.0 with the
traversal) — all **leak**.

## Results

Strict: `Results: 34 passed, 0 failed` · All-leak: `Results: 36 passed, 0
failed` · FP: `Results: 7 passed, 0 failed`