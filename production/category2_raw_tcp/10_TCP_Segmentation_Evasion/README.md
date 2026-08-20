# TCP Segmentation Evasion

The CVE-2021-42013 traversal request is split into many **small TCP segments**
(1–16 bytes each) with inter-segment gaps, so no single on-wire segment carries
the full malicious target contiguously. An inline detector that inspects each
segment — or a mid-stream analyzer that never performs full TCP reassembly —
would not see the attack signature; Apache reassembles the byte stream normally
and serves `/etc/passwd`.

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | `seg_case <name> <req> [segsize] [delay] [expect]` via the instrumented `seg_send` transport |
| `run_tests.sh` | Strict suite: 8 cases (fixed-size, token-boundary-carving, header-then-URL, delay jitter) |
| `run_all_leak.sh` | All-leak suite: 8 cases |
| `run_fp.sh` | False-positive suite: 3 cases (benign test page segmented identically) |

`seg_send` (in `netlib.sh`) writes the request stream in fixed-size segments
with configurable inter-segment delay — byte-for-byte identical to `net_send`
in content, but fragmented at the TCP write boundary.

## Usage

```bash
docker start vuln_apache
./run_tests.sh      # strict: 8 cases must leak
./run_all_leak.sh   # all-leak: 8 cases must leak
./run_fp.sh         # false positives: 3 cases must serve the benign page
```

## Technique

- **s1/a1 — fixed-size segmentation** (1/2/3/4/6/8/12/16 bytes): the whole
  request (`GET /icons/.%%32%65/.../etc/passwd HTTP/1.1...`) drips out in tiny
  segments.
- **s2/a2 — token-boundary carving** (5/3/2-byte segments): the `%%32%65`
  sequences and `.` path markers are deliberately carved across segment
  boundaries, so an analyzer that only decodes whole segments misses them.
- **s3/a3 — segmented headers + full URL last**: benign-looking header bytes
  arrive first in small segments; the traversal URL lands in the final segment
  (mimics a long page URL).
- **s4 — interleaved timing gaps**: varied inter-segment delay jitter.

## Results

Strict: `Results: 8 passed, 0 failed` · All-leak: `Results: 8 passed, 0 failed`
· FP: `Results: 3 passed, 0 failed`