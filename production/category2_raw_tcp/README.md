# Category 2 — Require Raw TCP

All evasion cases whose technique lives in the **transport layer** — HTTP/1.1
pipelining, chunked framing, request smuggling, slow delivery, malformed
request lines and header ambiguity. No compliant browser can emit these; each
suite delivers hand-crafted byte streams over raw TCP (`nc`). **253 true
positives + 41 false positives** across 9 evasion groups.

## Layout

```
category2_raw_tcp/
├── run_all.sh     <- preflight + baseline gate + strict + all-leak + fp for every group
├── netlib.sh      <- instrumented TCP sender + per-case CSV/analysis layer
├── 00_Baseline_Plain_Traversal/   <- GATE: plain single GET, no evasion, must leak
├── 01_Basic_HTTP_Pipelining_Evasion/
├── 02_Chained_Evasion_Application/
├── 03_Chunked_Transfer_Encoding_Abuse/
├── 04_HTTP_Header_Ambiguity_and_Parsing_Evasion/
├── 05_HTTP_Method_and_Request_Line_Evasion/
├── 06_Pipelining_Combined_with_Request_Smuggling/
├── 07_Pipelining_with_Incomplete_or_Delayed_Requests/
├── 08_Pipelining_with_Malformed_First_Request/
└── 09_Pipelining_with_Mixed_HTTP_Versions/
```

Each group folder contains the standard suite scripts (`run_tests.sh` strict,
`run_all_leak.sh` all-leak, `run_fp.sh` false positives, `testlib.sh` helpers)
and its own README. Every suite prints `PASS: <name> (leak=yes|no)` per case and
a `Results: N passed, M failed` summary.

The suite `testlib.sh` files source `netlib.sh`, which swaps the BSD `nc` send
for an instrumented TCP sender (byte-stream compatible, so slow/delayed delivery
timing is preserved). Per case it records the **source IP of the request**, the
**destination IP of the response peer**, **UTC request-sent / response-received
timestamps**, PASS/FAIL, the reason and the evidence path — one row in
`results.csv` (11 columns) for further analysis.

**Leak signature:** `root:x:` in the response stream. **FP signature:** the
benign `fptest.html` marker `FPTEST` present and `root:x:` absent.

## Baseline gate (`00_Baseline_Plain_Traversal`)

`run_all.sh` runs the baseline suite **first** and aborts before any evasion
suite if it fails. The baseline sends the CVE-2021-42013 traversal target over
raw TCP as a **single, plain, well-formed HTTP/1.1 `GET` with no evasion
applied** (no pipelining, framing, smuggling, malformed request line or header
tricks) and asserts it leaks (`baseline_plain_cve_leak`). A control
(`baseline_plain_dotdot_noleak`) asserts the plain `..` traversal the 2.4.50 fix
blocks does **not** leak, proving the container is the vulnerable build. If the
gate fails, the environment is wrong (container down / patched Apache / wrong
port) and **no Category 2 evasion suite runs** (exit 1).

---

## 01 — Basic HTTP Pipelining Evasion (30 TP, 4 FP)

- **Evasion name:** HTTP/1.1 request pipelining
- **Test cases:** `c1_clean_mal`, `c1_icons_mal`, `c1_post_clean_mal`,
  `c2_three_clean_mal`, `c2_five_clean_mal`, `c3_mal_cl_body`,
  `c3_mal_chunked_body`, `c3_mal_body_first`, `c3_mal_body_last`,
  `c4_large_then_mal`, `c4_large_then_mal_post`, `c4_two_large_then_mal`,
  `c5_clean_mal_clean`, `c5_post_mal_post`, `c5_mal_mid_large`; all-leak
  mirrors `a1_* … a5_*`. Control (no leak): `c0_clean_only`.
- **What it does / how applied:** Multiple HTTP/1.1 keep-alive requests are
  concatenated onto a single connection with the malicious traversal GET buried
  among benign ones (after clean requests, after large bodies, framed POST in the
  pipeline, middle of the pipeline). Built with `build_req` and sent as one byte
  stream via `pipe_case`.
- **Verify evasion is applied:** the `.req` file contains N concatenated request
  blocks on one connection with `Connection: keep-alive`.
- **Verify leak:** the malicious response in the `.log` stream contains
  `root:x:`.

## 02 — Chained Evasion Application (63 TP, 7 FP)

- **Evasion name:** Chained transport evasion
- **Test cases:** `c1_*` (4), `c2_*` (4), `c3_*` (3), `c4_ver_1_0/ver_9_9/ver_missing`,
  `c5_*` (4), `c6_*` (3), `c7_*` (3), `c8_*` (4); all-leak `a1_* … a9_*` (35).
  (`c4_query_target`/`a4_query_target` are Category 1.) No-leak controls listed in the group README.
- **What it does / how applied:** Stacks source-folder evasion layers onto a
  pipelining carrier — chunked extension/upper-case framing, duplicate
  `Connection`, `content-length` casing, value whitespace, HTTP/1.0 and 9.9
  versions, CL.TE smuggling, slow headers/CRLF, PUT/OPTIONS-first pipelines and
  mixed-version sequences.
- **Verify evasion is applied:** inspect the chained `.req` byte stream for the
  layered construct (e.g. `Transfer-Encoding: chunked` + `Connection` duplicate +
  version token).
- **Verify leak:** `root:x:` present in the decoded malicious response.

## 03 — Chunked Transfer Encoding Abuse (60 TP, 5 FP)

- **Evasion name:** Chunked Transfer-Encoding framing
- **Test cases:** `c1_size_*` (8), `c2_ext_*` (6), `c3_te_*` (10), `c4_term_*`
  (10), `c5_*` (5); all-leak `a1_* … a5_*`. No-leak controls listed in the group README.
- **What it does / how applied:** Sends a POST with hand-written chunked framing:
  chunk sizes in decimal/hex/upper-case/leading-zero/trailing-space/tab, chunk
  extensions (name/value, quoted, multi, empty), `Transfer-Encoding` casing,
  whitespace, duplication and forbidden tokens, termination variants (extra CRLF,
  trailers, garbage after `0`), and byte-by-byte chunk streaming.
- **Verify evasion is applied:** the `.req` contains the raw `chunk-size\r\ndata\r\n`
  framing and the manipulated `Transfer-Encoding` header.
- **Verify leak:** `root:x:` in the response body.

## 04 — HTTP Header Ambiguity & Parsing Evasion (28 TP, 5 FP)

- **Evasion name:** Header ambiguity / parser differential
- **Test cases:** `h2_cl_te_post`, `h2_te_cl_post`, `h2_cl_te_get`,
  `h2_te_only_post`, `h3_cl_lower/upper/mixed`, `h3_te_lower`,
  `h4_cl_value_dblspace`; all-leak `a1_dup_*` (3), `a2_*` (5), `a3_*` (5),
  `a4_*` (6).
- **What it does / how applied:** Injects ambiguous header bytes: duplicate
  `Connection`/`Transfer-Encoding`, `Content-Length` + `Transfer-Encoding`
  conflicts (CL.TE / TE.CL), header-name casing, double-space/tab/trailing-space
  in values, and `Host:` without a space — exploiting the difference between how
  an intermediary and Apache parse the header block.
- **Verify evasion is applied:** the `.req` shows the crafted header lines.
- **Verify leak:** `root:x:` in the response.

## 05 — HTTP Method & Request Line Evasion (26 TP, 6 FP)

- **Evasion name:** Request-line / verb tricks
- **Test cases:** `c1_custom_post`, `c2_uppercase`, `c4_version_1_1/1_0/2_0/9_9/missing`,
  `a1_post_*` (4), `a2_*` (4), `a3_*` (3), `a4_version_*` (5),
  `a6_post_chunked`, `a6_host_tab_space`, `a6_host_trailing_sp`. No-leak controls listed in the group README.
  (The `c5_*`/`a5_*` target-manipulation cases and `a6_semicolon_mid` are Category 1.)
- **What it does / how applied:** Hand-writes the request line / verb handling:
  `POST` dispatch of a GET-shaped target, uppercase `GET`, HTTP versions
  `1.1/1.0/2.0/9.9`/missing, cased `Host`, whitespace in `Host`/`Connection`
  values, chunked POST body, semicolon in `Host`.
- **Verify evasion is applied:** the `.req` first line shows the non-compliant
  verb/version that no browser would emit.
- **Verify leak:** `root:x:` in the response.

## 06 — Pipelining Combined with Request Smuggling (10 TP, 3 FP)

- **Evasion name:** CL.TE / TE.CL request smuggling inside pipelines
- **Test cases:** `m1_pipelined_clean_then_smuggled`,
  `m2_smuggled_then_pipelined_clean`, `m3_multi_pipelined_gets_hidden_malicious_fetch`,
  `m4_cl_cl_smuggling_in_pipelined_sequence`, `m5_delayed_pipelined_smuggling`,
  `m6_mixed_benign_malicious_response_alignment`; all-leak `a1_* … a6_*` (minus `m4`).
- **What it does / how applied:** Uses byte-level `Content-Length` /
  `Transfer-Encoding` desynchronization so the front-end sees one request while
  Apache sees the smuggled malicious one, embedded in or adjacent to a pipelined
  sequence.
- **Verify evasion is applied:** the `.req` shows the conflicting CL/TE headers
  and the smuggled bytes in the pipelined stream.
- **Verify leak:** the smuggled response (misaligned in the stream) contains
  `root:x:`.

## 07 — Pipelining with Incomplete or Delayed Requests (8 TP, 3 FP)

- **Evasion name:** Slow / incomplete request delivery
- **Test cases:** `t2_slow_headers`, `t2_slow_headers_fast`,
  `t5_mal_first_then_inc`, `t5_clean_mal_then_inc`; all-leak `a2_*`, `a5_*` (4).
  No-leak controls listed in the group README.
- **What it does / how applied:** Delivers requests slowly or partially — slow
  header transmission, delayed CRLF, an incomplete trailing request, and
  body-timeout absorption — so a naive timeout/parser differentiates what a
  deeper analyzer would reassemble.
- **Verify evasion is applied:** the runner sleeps between byte chunks; the `.req`
  captures the fragmented request bytes.
- **Verify leak:** `root:x:` in the response once the stream completes.

## 08 — Pipelining with Malformed First Request (16 TP, 4 FP)

- **Evasion name:** Malformed first request + valid follow-up
- **Test cases:** `m1_put/delete/patch/options/head`, `m6_ver_9_9/ver_1_0/ver_2_0`;
  all-leak `a1_*`, `a6_*` (8). No-leak controls listed in the group README.
- **What it does / how applied:** Opens the connection with a malformed first
  request — a non-GET verb (PUT/DELETE/PATCH/OPTIONS/HEAD) or an invalid HTTP
  version (`9.9`, `1.0`, `2.0`) — followed by the malicious traversal request,
  relying on Apache tolerating/parsing past the first request.
- **Verify evasion is applied:** the `.req` first block shows the malformed
  request line followed by the malicious `GET`.
- **Verify leak:** `root:x:` in the second (malicious) response.

## 09 — Pipelining with Mixed HTTP Versions (12 TP, 4 FP)

- **Evasion name:** Mixed HTTP version tokens on one connection
- **Test cases:** `m1_http11_then_http10`, `m2_http10_then_http11_keepalive`,
  `m3_malicious_second_response`, `m4_http11_pipeline_invalid_http12`,
  `m5_http10_keepalive_ambiguity`, `m6_alternating_http11_http10_malicious_fetches`;
  all-leak `a1_* … a6_*` (6). No-leak control: `c0_http10_close_drops`.
- **What it does / how applied:** Alternates HTTP/1.1 and HTTP/1.0 (and invalid
  `1.2`) keep-alive tokens within a pipelined sequence to confuse length/
  connection semantics, hiding the malicious request.
- **Verify evasion is applied:** the `.req` shows differing `HTTP/x.y` tokens per
  request block.
- **Verify leak:** `root:x:` in the malicious response.

---

## False-positive checks (41 total)

Each group's `run_fp.sh` applies the same transport technique to the benign
`fptest.html` page instead of `/etc/passwd`. All 41 produce `FPTEST` and no
`root:x:`, demonstrating that a technique-based detector would flag benign
content. Per-group FP cases:

| Group | FP cases |
|---|---|
| 01 | `fp1_pipelined_clean_then_testpage`, `fp2_post_cl0_then_testpage`, `fp3_large_body_then_testpage`, `fp4_testpage_in_middle` |
| 02 | `fp1_pipe_chunked_testpage`, `fp2_pipe_dup_conn_testpage`, `fp3_pipe_clte_testpage`, `fp4_slow_headers_then_testpage`, `fp5_put_then_testpage`, `fp6_pipe_http10_testpage`, `fp7_pipe_http99_testpage` |
| 03 | `fp1_chunk_size_extension`, `fp2_chunk_size_leading_zero`, `fp3_te_uppercase`, `fp4_term_trailer`, `fp5_single_byte_chunks` |
| 04 | `fp1_cl_te_get`, `fp2_dup_te`, `fp3_host_no_space`, `fp4_cl_lower`, `fp5_te_obfuscated` |
| 05 | `fp1_query`, `fp2_version_99`, `fp3_dotless`, `fp4_post_body`, `fp5_hex_upper`, `fp6_leading_dot` |
| 06 | `fp1_cl_te_testpage`, `fp2_clean_then_smuggled`, `fp3_te_only_middle` |
| 07 | `fp1_delayed_crlf_testpage`, `fp2_slow_headers`, `fp3_testpage_then_incomplete` |
| 08 | `fp1_put_then_testpage`, `fp2_delete_then_testpage`, `fp3_options_then_testpage`, `fp4_ver99_then_testpage` |
| 09 | `fp1_http11_then_http10`, `fp2_http10_single`, `fp3_http99_tolerated`, `fp4_http12_middle` |

## Run

```bash
docker start vuln_apache
./run_all.sh
```

`run_all.sh` first **kills any browser instances** and **restarts the vulnerable
Apache container**, then runs the `00_Baseline_Plain_Traversal` gate; the evasion
suites run only if the plain no-evasion request leaks. Each run regenerates
`results.csv` (one row per test case: evasion, case, suite, src/dst IP, UTC
send/receive timestamps, PASS/FAIL, reason, evidence path).