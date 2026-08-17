# Pipelining with Incomplete or Delayed Requests

Tests exercising **incomplete or slowly-delivered requests pipelined with a
malicious traversal request** against a vulnerable Apache 2.4.50 container
(CVE-2021-42013 path traversal). Requests are sent over one TCP connection
with truncated headers, byte-by-byte delivery, or partial bodies; verification
detects a `/etc/passwd` leak.

Effective Apache behavior on this container (empirically verified):
`mod_reqtimeout`'s effective default applies — a header or body that stalls
triggers **HTTP 408 after ~20s** (measured), and Apache does not close the
connection immediately after the 408. Requests are only parsed once complete,
so an incomplete request ahead of the malicious one swallows/drops it, while
complete requests already parsed (or delivered before the stall) are served.

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | Shared helpers plus `slow_case <name> <req> <delay>` and `hold_case <name> <partial> <hold>` |
| `run_tests.sh` | Strict suite: 10 cases across T1–T5 (leak=yes/no assertions) |
| `run_all_leak.sh` | All-leak suite: 4 cases where the malicious request is fully delivered (slow headers, or before an incomplete request) |
| `test_incomplete/`, `test_incomplete_all/` | Per-case response logs (git-ignored) |

## Usage

```bash
docker start vuln_apache   # CVE-2021-42013 lab container, port 8080
./run_tests.sh             # strict: asserts leak=yes|no per case (T4 adds ~50s for the two 408 timeouts)
./run_all_leak.sh          # all-leak: every case must leak /etc/passwd
```

## Category Mapping

### T1. Incomplete headers
`t1_headers_then_mal` — `GET / HTTP/1.1\r\nHost: loca` (no terminator) followed
by the malicious request, then close → Apache treats everything as one
unterminated header block → **400, no leak**.

### T2. Slow headers
`t2_slow_headers` (byte every 80 ms), `t2_slow_headers_fast` (byte every 20 ms)
— the first request is delivered byte-by-byte (slowloris-style) but completes
well inside the ~20s request timeout, then the malicious request follows →
both processed — all **leak**.

### T3. Incomplete body
`t3_body_absorbs_mal` (`POST /` with `Content-Length: 10` but 5 bytes sent, the
malicious request appended then close) → the first 5 bytes of the malicious
request are consumed as body, the remainder forms a garbage request → **no
leak**. `t3_body_incomplete_close` (`Content-Length: 200`, body never
completes, close) → **400, no leak**.

### T4. Timeout probe
`t4_header_timeout` (truncated headers, connection held open), `t4_body_timeout`
(`POST` with `Content-Length: 10`, 5 bytes, held) → Apache's request-read
timeout fires after ~20s with **HTTP 408, no leak** (malicious never parsed).

### T5. Mixed complete/incomplete
`t5_mal_first_then_inc` (malicious then incomplete) → malicious is fully
parsed first — **leak**. `t5_clean_then_inc` (clean then incomplete) → only
clean served, **no leak**. `t5_clean_mal_then_inc` (clean, malicious,
incomplete) → malicious served before the stall — **leak**.

## Results

Strict: `Results: 10 passed, 0 failed` · All-leak: `Results: 4 passed, 0 failed`