# Diffused CGI Body

The CVE-2021-42013 **RCE** (`POST /cgi-bin/.%%32%65/.../bin/sh`) is fired, but
the shell command body (`echo\ncat /etc/passwd\n`) is **diffused over the
transport**: chunked framing, slow byte-by-byte body delivery, or segmented
delivery — so the command bytes never appear contiguously in the request stream
an NGFW inspects. The command still executes and the response leaks
`/etc/passwd`.

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | `chunked_rce <name> <framing>`, `slow_rce <name> <body> <delay>`, `RCE_TARGET`/`RCE_BODY` |
| `run_tests.sh` | Strict suite: 6 cases (chunked, 1-byte chunks, chunk extensions, slow body ×2, segmented body) |
| `run_all_leak.sh` | All-leak suite: 4 cases |
| `run_fp.sh` | False-positive suite: 2 cases against the benign `test_cgi.sh` CGI |

## Usage

```bash
docker start vuln_apache
./run_tests.sh      # strict: 6 cases must leak
./run_all_leak.sh   # all-leak: 4 cases
./run_fp.sh         # false positives: 2 cases must serve the benign page
```

## Technique

- **Chunked framing** (`d1/d2/d3`): the command body is delivered as
  `Transfer-Encoding: chunked` with line chunks, single-character chunks, or
  chunk extensions + odd sizes. The wire carries only `size\r\ndata\r\n` blocks,
  never the contiguous command.
- **Slow body** (`d4/d5`): `Content-Length` framing with the body dripped
  byte-by-byte (20/50 ms), well inside the ~20 s request timeout.
- **Segmented body** (`d6`): fast headers, body split into 4-byte TCP segments.

## Results

Strict: `Results: 6 passed, 0 failed` · All-leak: `Results: 4 passed, 0 failed`
· FP: `Results: 2 passed, 0 failed`