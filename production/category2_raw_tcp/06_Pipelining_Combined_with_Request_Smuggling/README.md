# Pipelining Combined with Request Smuggling

Tests combining **HTTP request pipelining with request-smuggling framing**
against a vulnerable Apache 2.4.50 container (CVE-2021-42013 path traversal).
Requests carrying the CL.TE / CL.CL ambiguity are interleaved into pipelines
over one TCP connection; verification detects a `/etc/passwd` leak.

Apache 2.4.50 semantics observed (empirically):
- **CL.TE**: Apache honors `Transfer-Encoding` over `Content-Length`, so a
  request carrying both is framed by TE. When it targets the traversal path it
  is served (**leak**). Apache answers any CL+TE request with
  `Connection: close`, so requests pipelined *after* a CL+TE request are
  dropped.
- **CL.CL**: duplicate `Content-Length` is rejected with **400** — no leak.
- **TE-only**: `Transfer-Encoding: chunked` without `Content-Length` keeps the
  connection alive, so pipelined requests around it align 1:1.

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | Shared helpers (incl. `pipe_case`) |
| `run_tests.sh` | Strict suite: 6 cases (5 leaking + CL.CL rejection) |
| `run_all_leak.sh` | All-leak suite: 5 cases, every one leaks `/etc/passwd` |
| `test_smuggle/`, `test_smuggle_all/` | Per-case response logs (git-ignored) |

## Usage

```bash
docker start vuln_apache   # CVE-2021-42013 lab container, port 8080
./run_tests.sh             # strict: asserts leak=yes|no per case
./run_all_leak.sh          # all-leak: every case must leak /etc/passwd
```

## Category Mapping

### 1. Pipelined clean then smuggled
`m1_pipelined_clean_then_smuggled` — clean `GET /` keep-alive, then a CL.TE
`POST` to the traversal → clean served first, then the TE-framed traversal
leaks (connection closes after) — **leak**.

### 2. Smuggled then pipelined clean
`m2_smuggled_then_pipelined_clean` — CL.TE `POST` to the traversal first, then
a pipelined clean `GET /` → the smuggled request leaks; the CL+TE response
closes the connection so the trailing clean request is dropped — **leak**.

### 3. Multi pipelined GETs hiding the malicious fetch
`m3_multi_pipelined_gets_hidden_malicious_fetch` — two clean `GET`s then the
CL.TE traversal `POST` (the malicious fetch hidden as the smuggled request in
the pipeline) → all three served, leak on the last — **leak**.

### 4. CL.CL smuggling in pipelined sequence
`m4_cl_cl_smuggling_in_pipelined_sequence` — clean `GET /`, then a `POST /`
with duplicate `Content-Length: 0` / `Content-Length: 4`, then a clean `GET /`
→ Apache rejects any duplicate Content-Length with **400, no leak** (the CL.CL
ambiguity does not work against Apache 2.4.50).

### 5. Delayed pipelined smuggling
`m5_delayed_pipelined_smuggling` — clean `GET /`, then the CL.TE traversal
headers are sent, the chunked terminator `0\r\n\r\n` is delivered after a 1s
delay → Apache waits for the TE body within the timeout and serves the
traversal — **leak**.

### 6. Mixed benign/malicious response alignment
`m6_mixed_benign_malicious_response_alignment` — clean `GET /`, a TE-only
`POST` to the traversal (keep-alive), clean `GET /icons/` → three responses
aligned 1:1 with the pipelined requests, the leak in the middle — **leak**.

## Results

Strict: `Results: 6 passed, 0 failed` · All-leak: `Results: 5 passed, 0 failed`