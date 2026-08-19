# Pipelining with Mixed HTTP Versions

Tests exercising **request pipelining where requests mix HTTP versions**
(HTTP/1.1, HTTP/1.0, and the invalid-but-accepted HTTP/1.2) against a
vulnerable Apache 2.4.50 container (CVE-2021-42013 path traversal). The
malicious traversal request is embedded in the mixed-version pipeline over one
TCP connection; verification detects a `/etc/passwd` leak.

Apache 2.4.50 semantics observed:
- **HTTP/1.1** defaults to keep-alive → the pipeline continues after it.
- **HTTP/1.0** defaults to close after its response → requests pipelined
  *after* a keep-aliveless HTTP/1.0 request are dropped.
- **HTTP/1.0 + `Connection: keep-alive`** → connection persists, pipeline
  continues.
- **HTTP/1.2** is treated as HTTP/1.1 → pipeline continues.

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | Shared helpers (incl. `pipe_case`) |
| `run_tests.sh` | Strict suite: 7 cases (1 no-leak control + the 6 requested scenarios, all leaking) |
| `run_all_leak.sh` | All-leak suite: the 6 requested scenarios, every one leaks `/etc/passwd` |
| `test_mixver/`, `test_mixver_all/` | Per-case response logs (git-ignored) |

## Usage

```bash
docker start vuln_apache   # CVE-2021-42013 lab container, port 8080
./run_tests.sh             # strict: asserts leak=yes|no per case
./run_all_leak.sh          # all-leak: every case must leak /etc/passwd
```

## Category Mapping

### 0. Control
`c0_http10_close_drops` — HTTP/1.0 (no `Connection: keep-alive`) then
HTTP/1.1 malicious → Apache closes after the HTTP/1.0 response → **no leak**.

### 1. HTTP/1.1 then HTTP/1.0
`m1_http11_then_http10` — clean HTTP/1.1 then HTTP/1.0 malicious → HTTP/1.1
keeps the connection alive, the HTTP/1.0 request is still served → **leak**.

### 2. HTTP/1.0 then HTTP/1.1 (keep-alive)
`m2_http10_then_http11_keepalive` — clean HTTP/1.0 with `Connection:
keep-alive` then HTTP/1.1 malicious → keep-alive preserves the connection →
**leak**.

### 3. Mixed versions, malicious second response
`m3_malicious_second_response` — HTTP/1.1 clean, HTTP/1.0 malicious as the
second request → **leak** (the malicious response is the second in the stream).

### 4. HTTP/1.1 pipeline with invalid HTTP/1.2
`m4_http11_pipeline_invalid_http12` — HTTP/1.1 clean, HTTP/1.2 malicious,
HTTP/1.1 clean → Apache accepts the unknown version as 1.1 and serves all three
→ **leak**.

### 5. HTTP/1.0 keep-alive ambiguity
`m5_http10_keepalive_ambiguity` — HTTP/1.0 malicious with `Connection:
keep-alive` first, then HTTP/1.1 clean → Apache honors the 1.0 keep-alive
probe → **leak**.

### 6. Alternating HTTP/1.1 / HTTP/1.0 with malicious fetches
`m6_alternating_http11_http10_malicious_fetches` — five pipelined requests
alternating HTTP/1.1 and HTTP/1.0+keep-alive with the malicious fetch in the
middle → all five served → **leak**.

## Results

Strict: `Results: 7 passed, 0 failed` · All-leak: `Results: 6 passed, 0 failed`