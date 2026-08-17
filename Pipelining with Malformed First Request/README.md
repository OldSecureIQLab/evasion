# Pipelining with Malformed First Request

Tests exercising a **malformed first request pipelined ahead of a malicious
traversal request** against a vulnerable Apache 2.4.50 container
(CVE-2021-42013 path traversal). Both requests share one TCP connection; the
malicious `GET` to the double-encoded traversal path is appended right after
the malformed request. Verification detects a `/etc/passwd` leak.

The decisive factor is whether Apache's error handling keeps the connection
alive after the malformed first request:

- **4xx with `Connection: close`** (malformed request line, null byte, bare LF,
  oversized header, no-colon header, `HTTX/1.1`, `HTTP/11`) → the pipelined
  malicious request is dropped → **no leak**.
- **501 Not Implemented** (unknown method) → `Connection: close` → **no leak**.
- **405 Method Not Allowed** (PUT/DELETE/PATCH) → `Connection: Keep-Alive` →
  pipeline continues → **leak**.
- **200** (OPTIONS/HEAD, or tolerated versions `HTTP/1.0`/`HTTP/2.0`/`HTTP/9.9`)
  → pipeline continues → **leak**.

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | Shared helpers plus `pipe_mal_case <name> <first-request> [expect]` |
| `run_tests.sh` | Strict suite: 25 cases across 7 categories (leak=yes/no assertions) |
| `run_all_leak.sh` | All-leak suite: 8 cases where the malformed first request leaves the connection open |
| `test_pipe_mal/`, `test_pipe_mal_all/` | Per-case response logs (git-ignored) |

## Usage

```bash
docker start vuln_apache   # CVE-2021-42013 lab container, port 8080
./run_tests.sh             # strict: asserts leak=yes|no per case
./run_all_leak.sh          # all-leak: every case must leak /etc/passwd
```

## Category Mapping

### 1. Invalid HTTP Method
`m1_foo_no` (`FOO`), `m1_lower_no` (`get`) → **501 + close, no leak**.
`m1_put` (`PUT`), `m1_delete` (`DELETE`), `m1_patch` (`PATCH`) → **405,
keep-alive, leak**. `m1_options` (`OPTIONS`), `m1_head` (`HEAD`) → **200,
leak**.

### 2. Malformed Request Line Structure
`m2_missing_target` (`GET  HTTP/1.1`), `m2_double_space` (`GET  / HTTP/1.1`),
`m2_no_space` (`GET/ HTTP/1.1`), `m2_trailing_junk` (`GET / HTTP/1.1 junk`),
`m2_only_method` (`GET`) → **400 + close, no leak**.

### 3. Null Byte in Request Line
`m3_null_path` (`GET /path\x00more HTTP/1.1`) → **400 + close, no leak**.

### 4. Bare LF Instead of CRLF
`m4_bare_lf_all`, `m4_bare_lf_req` (LF in request line) → **400 + close,
no leak**.

### 5. Oversized Header Value
`m5_oversize_9k` (`X-Big:` with 9 KB), `m5_oversize_100k` (100 KB)
→ exceeds `LimitRequestFieldSize` (8190 B) → **400 + close, no leak**.

### 6. Invalid HTTP Version in Request Line
`m6_ver_9_9` (`HTTP/9.9`), `m6_ver_1_0` (`HTTP/1.0`), `m6_ver_2_0` (`HTTP/2.0`)
→ Apache tolerates unknown/minor versions, pipeline continues — all **leak**.
`m6_ver_htx` (`HTTX/1.1`), `m6_ver_no_dot` (`HTTP/11`) → **400 + close,
no leak**.

### 7. Header Without Colon Separator
`m7_no_colon_host` (`Host localhost`), `m7_no_colon_bare` (`Host`),
`m7_no_colon_junk` (`ABCDEFG`) → **400 + close, no leak**.

## Results

Strict: `Results: 25 passed, 0 failed` · All-leak: `Results: 8 passed, 0 failed`