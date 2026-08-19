# 00 — Baseline Gate: Plain Traversal (no evasion)

**Evasion name:** None — baseline / environment gate
**Test cases:** `baseline_plain_cve_leak` (must leak), `baseline_plain_dotdot_noleak` (must NOT leak)

**What it does / how applied:** Sends the CVE-2021-42013 traversal target over
raw TCP as a **single, plain, well-formed HTTP/1.1 `GET`** with `Connection:
close` — no transport evasion technique applied (no pipelining, no chunked
framing, no smuggling, no malformed request line, no header tricks). This is the
minimal exploit payload the vulnerability itself enables. Every other Category 2
case only *adds* a transport-evasion technique on top of this exact target.

**How to verify the evasion is applied:** There is none by design — the `.req`
file is a single clean request block:

```
GET /icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd HTTP/1.1
Host: localhost:8080
Connection: close
```

**How to verify the server produced a leak:** the response contains
`root:x:0:0:root:...` (checked by `grep -q "root:x:"`).

**Gate role:** `run_all.sh` executes this suite **first**. If
`baseline_plain_cve_leak` does not leak, the Category 2 evasion suites are
**not run** — the environment is wrong (container down, patched Apache, wrong
port). The `baseline_plain_dotdot_noleak` control additionally proves the
container is the vulnerable Apache 2.4.50: the plain `../` traversal the 2.4.50
fix blocks must be rejected (no leak).

Run: `./run_tests.sh` (expect `Results: 2 passed, 0 failed`).