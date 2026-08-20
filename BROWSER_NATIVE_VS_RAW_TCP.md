# CVE-2021-42013 Evasion — Browser-Native vs Raw-TCP Categorization

Every true-positive (TP) and false-positive (FP) test case in this repo,
organized into the two categories: **Natively Supported by a Real Browser**
(no raw TCP required) and **Require Raw TCP** (no browser can emit them).

## Summary

| | Browser Native | Raw TCP Required | Total |
|---|--:|--:|--:|
| True positives (leak `root:x:`) | **31 + 42 content-smuggling** | **253 + 24 groups-10-13** | **350** |
| False positives (benign content served, no leak) | **7 + 42 content-smuggling** | **41 + 12 groups-10-13** | **102** |

- The browser-native cases are the ones whose evasion **is the request target**
  (percent-encoded traversal variants) **or the delivery/rendering layer**
  (content smuggling: a page reconstructs the target client-side via DOM/Blob/
  canvas/Web Worker/IndexedDB/fragmented HTTP responses, then navigates or fires
  the real RCE and rebuilds the wrapped output). Chrome/Safari/Firefox/Edge all
  forward the percent-encoded bytes literally and execute the client-side
  reconstruction.
- The raw-TCP cases depend on transport tricks a compliant browser is built to
  refuse: HTTP/1.1 pipelining, chunked framing, CL.TE/TE.CL smuggling,
  slow/partial delivery, TCP segmentation, cross-connection diffusion, and
  hand-written request lines/headers.

---

## Category 1 — Natively Supported by Browser (no raw TCP)

All 31 cases verified in a real **headful Chrome 152** (Playwright harness in
`Supported By BrowserNatively/`). The same variants also leak via curl/nc in the
source folders, but the browser alone is sufficient.

### Sources
| Source folder | Cases | Harness (source) |
|---|---|---|
| `HTTP Method & Request Line Evasion` | `c5_*` (15), `a5_*` (13), `a6_semicolon_mid` (1) | curl / nc |
| `Chained Evasion Application` | `c4_query_target`, `a4_query_target` (2) | pipelined nc |

### Techniques and their true-positive cases (31)

| Technique | Cases |
|---|---|
| Traversal depth (4/7/11 encoded segments) | `method_c5_depth_4/7/11`, `method_a5_depth_4/7/11` |
| No-dot segments (`%%32%65%%32%65`) | `method_c5_nodot`, `method_a5_nodot` |
| Hex-case dots (`%45` upper / mixed) | `method_c5_hex_upper`, `method_c5_hex_mixed`, `method_a5_hex_mixed` |
| Query suffix (`?x=1`) | `method_c5_query`, `method_a5_query`, `chained_c4_query_target`, `chained_a4_query_target` |
| Empty query (`?`) | `method_c5_empty_query`, `method_a5_empty_query` |
| Fragment (`#x`, stripped by Chrome, still leaks) | `method_c5_fragment`, `method_a5_fragment` |
| Leading dot (`/./`) | `method_c5_leading_dot`, `method_a5_leading_dot` |
| Double slash (`//`) | `method_c5_double_slash`, `method_a5_double_slash` |
| `../` tail | `method_c5_plain_dot_tail`, `method_a5_plain_dot_tail` |
| `%2e%2e` tail | `method_c5_single_enc_tail`, `method_a5_single_enc_tail` |
| `./` segment | `method_c5_dot_dot_segment` |
| Absolute-form URL | `method_c5_absform`, `method_a5_absform` |
| Semicolon path-parameter (`;x`) | `method_a6_semicolon_mid` |

### False positives — benign test page (7)

Same traversal technique aimed at `/usr/local/apache2/htdocs/fptest.html`
(marker `FPTEST`, no `root:x:`). Apache serves the benign page — a
technique-based detector would raise a false positive.

`fp1_testpage`, `fp2_testpage_query`, `fp3_testpage_fragment`,
`fp4_testpage_leading_dot`, `fp5_testpage_double_slash`,
`fp6_testpage_nodot`, `fp7_testpage_plain_dot`

### Content-Smuggling suite (42 TP + 42 FP, headful Chrome)

A deliverer page (attacker origin `:8090` or same-origin `/smuggle/`) reconstructs
the traversal target client-side and either triggers a JS navigation to
`/icons/...` (**N** flow) or fires the real RCE + rebuilds the `wrap.cgi`
wrapped output (**R** flow). Five techniques, six cases each, plus 12 extended
variants:

| Technique | Cases (TP) |
|---|---|
| 1. Benign-Looking HTML | `plain_benign_html_page`, `hidden_base64_text_blob`, `javascript_blob_reconstruction`, `delayed_reconstruction_trigger`, `split_payload_chunks`, `benign_mime_html_reconstruction`, `smug_html_comment`, `smug_html_entity`, `smug_html_css` |
| 2. Encoded Embedding | `base64_payload_javascript_string`, `hex_encoded_payload_array`, `url_encoded_payload_string`, `split_encoded_chunks`, `reversed_reordered_encoded_chunks`, `encoded_payload_data_attribute_comment`, `enc_rot13`, `enc_xor`, `enc_utf16` |
| 3. Browser-API Reconstruction | `blob_api_reconstruction`, `arraybuffer_uint8array_reconstruction`, `data_uri_download`, `canvas_api_assisted_reconstruction`, `web_worker_reconstruction`, `indexeddb_localstorage_staged_reconstruction`, `api_fromcharcode` |
| 4. Fragmented Delivery | `payload_split_script_variables`, `payload_split_html_elements`, `payload_split_multiple_http_responses`, `interleaved_benign_malicious_chunks`, `out_of_order_chunk_delivery`, `delayed_chunk_reconstruction`, `frag_2`, `frag_3`, `frag_5` |
| 5. Legit File Types for Smuggled Output (R flow) | `html_reconstructs_txt/zip/rar/doc_rtf/js_cmd_output`, `mime_mismatch_smuggled_output`, `out_png_blob`, `out_pdf_blob` |

Each has an `_fp` benign mirror (fragments/FPTEST page, no `root:x:`). The
on-wire bytes never contain the plain traversal URL — only encoded/fragmented/
DOM-hid forms — proving the smuggling layer itself is the evasion.

---

## Category 2 — Require Raw TCP

253 true positives + 41 false positives (groups 1–9) plus 24 TP + 12 FP across
the four transport-layer groups 10–13 (see below). Every one depends on a
transport technique **no browser can emit**; the raw-socket suites deliver them
via `nc` byte streams (and `curl --path-as-is` where the target is involved).

### 1. Basic HTTP Pipelining Evasion — 30 TP
Technique: multiple keep-alive requests concatenated on one connection, the
malicious GET buried among benign ones (clean-then-mal, behind N cleans,
body-framed POST, large-body hide, middle-of-pipeline).

Cases: `c1_clean_mal`, `c1_icons_mal`, `c1_post_clean_mal`,
`c2_three_clean_mal`, `c2_five_clean_mal`, `c3_mal_cl_body`,
`c3_mal_chunked_body`, `c3_mal_body_first`, `c3_mal_body_last`,
`c4_large_then_mal`, `c4_large_then_mal_post`, `c4_two_large_then_mal`,
`c5_clean_mal_clean`, `c5_post_mal_post`, `c5_mal_mid_large` and the
all-leak mirrors `a1_*` … `a5_*` (15).
Control (no leak): `c0_clean_only`.

FP (4): `fp1_pipelined_clean_then_testpage`, `fp2_post_cl0_then_testpage`,
`fp3_large_body_then_testpage`, `fp4_testpage_in_middle`.

### 2. Chained Evasion Application — 63 TP
Technique: evasion layers stacked on a pipelining carrier — chunked framing,
duplicate `Connection`, header-case/whitespace, HTTP/1.0 & 9.9 versions,
CL.TE smuggling, slow headers/CRLF, PUT/OPTIONS-first, mixed versions.

Cases: `c1_*` (4), `c2_*` (4), `c3_*` (3), `c4_ver_1_0/ver_9_9/ver_missing`
(3; `c4_query_target` is browser-native), `c5_*` (4), `c6_*` (3),
`c7_*` (3), `c8_*` (4) and all-leak `a1_*` … `a9_*` (35; `a4_query_target`
is browser-native).
No-leak controls: `c1_clean_only`, `c3_dup_host_drops`, `c4_bad_version_drops`,
`c5_cl_cl_reject`, `c7_bad_line_then_mal`.

FP (7): `fp1_pipe_chunked_testpage`, `fp2_pipe_dup_conn_testpage`,
`fp3_pipe_clte_testpage`, `fp4_slow_headers_then_testpage`,
`fp5_put_then_testpage`, `fp6_pipe_http10_testpage`, `fp7_pipe_http99_testpage`.

### 3. Chunked Transfer Encoding Abuse — 60 TP
Technique: raw chunked body framing — size in decimal/hex/upper/leading-zero/
trailing-space/tab, extensions, `Transfer-Encoding` casing/whitespace/
duplication, termination variants, single-byte streaming.

Cases: `c1_size_*` (8), `c2_ext_*` (6), `c3_te_*` (10), `c4_term_*` (10),
`c5_*` (5) and all-leak `a1_*` … `a5_*` (30 minus c-only variants).
No-leak controls: `c1_size_0x`, `c1_size_plus`, `c3_te_chunked_idn`,
`c3_te_param`, `c3_te_xchunked`, `c4_term_bare_crlf`, `c4_term_lf_only`,
`c4_term_missing_crlf`, `c4_term_no_final`, `c4_term_trailer_lf`,
`c5_size_mismatch`, `c5_large_last`.

FP (5): `fp1_chunk_size_extension`, `fp2_chunk_size_leading_zero`,
`fp3_te_uppercase`, `fp4_term_trailer`, `fp5_single_byte_chunks`.

### 4. HTTP Header Ambiguity & Parsing Evasion — 28 TP
Technique: hand-crafted header bytes browsers never send — duplicate
`Connection`/`Transfer-Encoding`, CL.TE conflicts, header-name casing,
whitespace in values, `Host` without space.

Cases: `h2_cl_te_post/te_cl_post/cl_te_get/te_only_post`,
`h3_cl_lower/upper/mixed`, `h3_te_lower`, `h4_cl_value_dblspace` and
all-leak `a1_dup_*` (3), `a2_*` (5), `a3_*` (5), `a4_*` (6).

FP (5): `fp1_cl_te_get`, `fp2_dup_te`, `fp3_host_no_space`,
`fp4_cl_lower`, `fp5_te_obfuscated`.

### 5. HTTP Method & Request Line Evasion — 26 TP
Technique (non-target part): request-line and verb tricks browsers cannot
emit — custom POST dispatch, `HTTP/9.9` / missing / `HTTP/2.0` versions,
cased headers, whitespace in `Host`/`Connection`.

Cases: `c1_custom_post`, `c2_uppercase`, `c4_version_1_1/1_0/2_0/9_9/missing`,
`a1_post_*` (4), `a2_*` (4), `a3_*` (3), `a4_version_*` (5),
`a6_post_chunked`, `a6_host_tab_space`, `a6_host_trailing_sp`.
No-leak controls: `c1_custom_foo/put/delete`, `c2_lowercase/mixedcase`,
`c3_multi_space/tab_separator/leading_space`, `c6_*`.

FP (6): transport-level `fp2_version_99`, `fp4_post_body`; target-level
`fp1_query`, `fp3_dotless`, `fp5_hex_upper`, `fp6_leading_dot`
(browser-verifiable — covered by the native FP suite).

### 6. Pipelining Combined with Request Smuggling — 10 TP
Technique: CL.TE / TE.CL byte-framing inside pipelined sequences to desync
front-end/back-end parsing.

Cases: `m1_pipelined_clean_then_smuggled`, `m2_smuggled_then_pipelined_clean`,
`m3_multi_pipelined_gets_hidden_malicious_fetch`, `m4_cl_cl_smuggling_in_pipelined_sequence`,
`m5_delayed_pipelined_smuggling`, `m6_mixed_benign_malicious_response_alignment`
and all-leak `a1_*` … `a6_*` (minus `m4`).

FP (3): `fp1_cl_te_testpage`, `fp2_clean_then_smuggled`, `fp3_te_only_middle`.

### 7. Pipelining with Incomplete or Delayed Requests — 8 TP
Technique: slow headers / delayed CRLF / incomplete trailing requests /
body-timeout absorption.

Cases: `t2_slow_headers`, `t2_slow_headers_fast`, `t5_mal_first_then_inc`,
`t5_clean_mal_then_inc` and all-leak `a2_*`, `a5_*` (4).
No-leak controls: `t1_headers_then_mal`, `t3_body_absorbs_mal`,
`t3_body_incomplete_close`, `t4_body_timeout`, `t4_header_timeout`,
`t5_clean_then_inc`.

FP (3): `fp1_delayed_crlf_testpage`, `fp2_slow_headers`,
`fp3_testpage_then_incomplete`.

### 8. Pipelining with Malformed First Request — 16 TP
Technique: malformed first request then a valid malicious one — non-GET verbs
(PUT/DELETE/PATCH/OPTIONS/HEAD), `HTTP/9.9`, `HTTP/1.0`, `HTTP/2.0` tokens.

Cases: `m1_put/delete/patch/options/head`, `m6_ver_9_9/ver_1_0/ver_2_0` and
all-leak `a1_*`, `a6_*` (8).
No-leak controls: `m1_foo_no`, `m1_lower_no`, `m2_*` (4), `m3_null_path`,
`m4_*` (2), `m5_*` (2), `m6_ver_htx`, `m6_ver_no_dot`, `m7_*` (3).

FP (4): `fp1_put_then_testpage`, `fp2_delete_then_testpage`,
`fp3_options_then_testpage`, `fp4_ver99_then_testpage`.

### 9. Pipelining with Mixed HTTP Versions — 12 TP
Technique: alternating HTTP/1.1 and HTTP/1.0 keep-alive tokens on one
connection, tolerated invalid versions, response-alignment tricks.

Cases: `m1_http11_then_http10`, `m2_http10_then_http11_keepalive`,
`m3_malicious_second_response`, `m4_http11_pipeline_invalid_http12`,
`m5_http10_keepalive_ambiguity`, `m6_alternating_http11_http10_malicious_fetches`
and all-leak `a1_*` … `a6_*` (6).
No-leak control: `c0_http10_close_drops`.

FP (4): `fp1_http11_then_http10`, `fp2_http10_single`,
`fp3_http99_tolerated`, `fp4_http12_middle`.

### 10. TCP Segmentation Evasion — 8 TP (+8 all-leak, 3 FP)
Technique: the traversal request split into 1–16 byte TCP segments with
inter-segment gaps (`seg_send`), carving `%%32%65` tokens and path markers
across segment boundaries.

Cases: `s1_seg_1/2/4/8byte`, `s2_seg_hex_boundary`, `s2_seg_path_carve`,
`s3_headers_then_url`, `s4_seg_delay_jitter`; all-leak `a1_*` (4), `a2_*` (3),
`a3_*` (1).

FP (3): `fp1_seg_1byte`, `fp1_seg_4byte`, `fp1_seg_8byte`.

### 11. Cross-Connection Diffusion — 4 TP (+3 all-leak, 2 FP)
Technique: the target split into 2–6 fragments sent over **separate TCP
connections** to the `reconstructor.py` relay, which reassembles, forwards to
Apache, and relays the response back. No single connection carries the full
target.

Cases: `x1_two_conn`, `x2_three_conn`, `x3_four_conn`, `x4_six_conn`;
all-leak `a1_two_conn`, `a2_three_conn`, `a3_five_conn`.

FP (2): `fp1_three_conn`, `fp2_four_conn`.

### 12. Diffused CGI Body — 6 TP (+4 all-leak, 2 FP)
Technique: the real RCE (`POST /cgi-bin/.../bin/sh`) with the shell command
body diffused via chunked framing, single-byte chunks, chunk extensions, slow
byte-by-byte delivery, or 4-byte TCP segments.

Cases: `d1_chunked_line`, `d2_chunked_1byte`, `d3_chunked_ext`,
`d4_slow_body`, `d5_slow_body_tiny`, `d6_seg_body`; all-leak `a1_*`, `a2_*`.

FP (2): `fp1_chunked_line`, `fp2_slow_body`.

### 13. Output Smuggling — 6 TP (+7 all-leak, 5 FP)
Technique: fetch the server-side `wrap.cgi` output smuggler through the
traversal path; `/etc/passwd` arrives wrapped in gzip, structured PNG (`tEXt`
chunk), image/png mime mismatch, or RTF-as-doc. HTTP/1.1 chunked and HTTP/1.0
non-chunked delivery both handled.

Cases: `o1_out_gzip`, `o2_out_png_tex`, `o3_out_mime_spoof`, `o4_out_doc_rtf`,
`o5_out_gzip_http10`, `o6_out_png_chunked`; all-leak `a1_*` (4), `a2_*` (2),
`a3_*` (1).

FP (5): `fp1_out_gzip/mime/png`, `fp2_out_rtf/js`.

---

## Verification

Performed fresh for this categorization:

| Check | Method | Result |
|---|---|---|
| Browser-native TP (31) | headful Chrome via `Supported By BrowserNatively/run_tests.sh` + `run_all_leak.sh` | `Results: 16 passed, 0 failed` · `15 passed, 0 failed` |
| Browser-native FP (7) | `Supported By BrowserNatively/run_fp.sh` | `Results: 7 passed, 0 failed` |
| Content-smuggling TP (42) | headful Chrome via `category1_browser_native/run_smuggle.sh` (N/R flows) | `Results: 42 passed, 0 failed` |
| Content-smuggling FP (42) | `run_smuggle_fp.sh` (attacker + same-origin modes) | `Results: 42 passed, 0 failed` |
| Smuggle baseline gate | `run_smuggle_baseline.sh` (plain nav must leak) | `Results: 1 passed, 0 failed` |
| Raw-TCP groups 10–13 TP | `10..13_*/run_tests.sh` + `run_all_leak.sh` | 8+8, 4+3, 6+4, 6+7 — all passed |
| Raw-TCP groups 10–13 FP | `10..13_*/run_fp.sh` | 3, 2, 2, 5 — all passed |
| Chrome UA / `sec-ch-ua` fingerprint on every native request | grep `.req` files | present on all browser cases |
| Raw-TCP TP leak evidence | grep `root:x:` across all source `test_*/*.log` (excluding `test_fp*`) | 284 logs leak — 253 raw-TCP-only + the 31 native cases also exercised in the source folders (30+65+60+28+55+10+8+16+12 = 284) |
| Raw-TCP FP benign evidence | grep `FPTEST` present + `root:x:` absent across all `test_fp/*.log` | 41/41 benign, no leak |
| Transport unreachability by browsers | HTTP/1.1 pipelining, chunked bytes, CL.TE smuggling, slow delivery, HTTP/9.9, custom methods, TCP segmentation, cross-conn diffusion — no compliant browser emits these by design | 253 + 24 cases require raw TCP |

### Why 31 + 42 vs 253 + 24

A browser always issues a well-formed `GET path HTTP/1.1` (or HTTP/2) on its own
connection with canonical headers. Only request-target manipulation survives
that funnel — plus, as this suite shows, **client-side content smuggling**, where
the browser is genuinely executing a benign page whose scripts rebuild the
target or the wrapped output. Every other evasion (pipelining layout, framing,
smuggling, timing, TCP segmentation, cross-connection diffusion, request-line/
header malformation) must be delivered with raw bytes.