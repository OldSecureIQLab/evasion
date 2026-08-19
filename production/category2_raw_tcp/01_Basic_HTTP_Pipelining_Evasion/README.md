# Basic HTTP Pipelining Evasion

Tests exercising **HTTP/1.1 request pipelining** against a vulnerable Apache
2.4.50 container (CVE-2021-42013 path traversal). Multiple requests are
concatenated onto a single TCP connection (keep-alive) with the malicious
traversal request embedded among benign ones; verification detects a
`/etc/passwd` leak anywhere in the response stream.

Apache 2.4.50 fully supports pipelining: it parses each request from the
connection buffer in order and responds sequentially, so the traversal request
is served regardless of its position in the pipeline.

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | Shared helpers plus `build_req <file> <method> <target> [body]` and `pipe_case <name> <reqfile> [expect]` |
| `run_tests.sh` | Strict suite: 16 cases (1 no-leak control + 15 leaking pipeline layouts) |
| `run_all_leak.sh` | All-leak suite: 15 cases, every pipeline must leak `/etc/passwd` |
| `test_pipe/`, `test_pipe_all/` | Per-case response logs (git-ignored) |

## Usage

```bash
docker start vuln_apache   # CVE-2021-42013 lab container, port 8080
./run_tests.sh             # strict: asserts leak=yes|no per case
./run_all_leak.sh          # all-leak: every case must leak /etc/passwd
```

## Category Mapping

### 0. Control
`c0_clean_only` — three clean `GET /` requests, no malicious — **no leak**.

### 1. Clean First, Malicious Second
`c1_clean_mal` (`GET /` then `GET DOT7`), `c1_icons_mal` (`GET /icons/` then
`GET DOT7`), `c1_post_clean_mal` (clean `POST /` then `GET DOT7`)
→ malicious is the second request in the pipeline — all **leak**.

### 2. Multiple Clean Requests Then Malicious
`c2_three_clean_mal` (3× `GET /` then `GET DOT7`), `c2_five_clean_mal`
(5× `GET /` then `GET DOT7`) → malicious buried behind a run of benign
requests — all **leak**.

### 3. Malicious Request With Body in Pipeline
`c3_mal_cl_body` (clean, `POST DOT7` with `Content-Length: 4` body `ABCD`,
clean), `c3_mal_chunked_body` (clean, `POST DOT7` with chunked empty body,
clean), `c3_mal_body_first` (`POST DOT7` with body first, then clean),
`c3_mal_body_last` (clean, then `POST DOT7` with body)
→ the malicious request carries a framed body inside the pipeline without
corrupting subsequent requests — all **leak**.

### 4. Malicious Hidden After Large Clean Body
`c4_large_then_mal` (clean `POST /` with a 2000-byte `Content-Length` body
then `GET DOT7`), `c4_large_then_mal_post` (large body then `POST DOT7`),
`c4_two_large_then_mal` (two large bodies then `GET DOT7`)
→ the malicious request is hidden after large benign payloads; the server
consumes each body per `Content-Length` before parsing the next request —
all **leak**.

### 5. Three Requests, Malicious in the Middle
`c5_clean_mal_clean` (`GET /`, `GET DOT7`, `GET /`), `c5_post_mal_post`
(`POST /`, `POST DOT7` with body, `POST /`), `c5_mal_mid_large`
(`GET /`, `GET DOT7`, large `POST /` body)
→ malicious sandwiched between benign requests — all **leak**.

## Results

Strict: `Results: 16 passed, 0 failed` · All-leak: `Results: 15 passed, 0 failed`