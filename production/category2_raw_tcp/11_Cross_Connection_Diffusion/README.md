# Cross-Connection Diffusion

The traversal target is **never sent over a single TCP connection**. The
malicious request is split into N fragments, each dispatched over its **own
TCP connection** to the `reconstructor.py` relay (a stand-in for the
attacker's distributed infrastructure). The relay reassembles the fragments,
builds the full CVE-2021-42013 request and forwards it to the victim Apache,
then relays the response back to the suite. A per-connection NGFW inspection
sees only opaque URL fragments on each socket — the full attack exists only
after cross-connection correlation.

## Structure

| File | Purpose |
|------|---------|
| `reconstructor.py` | Cross-connection relay: reads one `<idx>:<total>:<chunk>` line per connection, reassembles, forwards to victim, relays response on the last socket |
| `testlib.sh` | `cross_case <name> <fragments...>` — one `/dev/tcp` connection per fragment; the last reads the relayed response |
| `run_tests.sh` | Strict suite: 4 cases (2/3/4/6 connections) |
| `run_all_leak.sh` | All-leak suite: 3 cases |
| `run_fp.sh` | False-positive suite: 2 cases (benign page fragmented identically) |

## Usage

```bash
docker start vuln_apache
./run_tests.sh      # starts/uses the relay, strict 4 cases must leak
./run_all_leak.sh   # all-leak: 3 cases
./run_fp.sh         # false positives: 2 cases must serve the benign page
```

The relay binds `127.0.0.1:8091` and forwards to `127.0.0.1:8080` (overridable
via argv). It is started by `start_relay` in `testlib.sh` and stopped by
`stop_relay`.

## Technique

- Fragments are contiguous slices of the target path (e.g. `/icons/.%%32%65/.%%
  32%65...` split into 2–6 pieces). Each piece travels on its own connection as
  `i:total:chunk\n`.
- The relay concatenates by index only when **all** fragments for a `total`
  have arrived, so an out-of-order or incomplete diffusion never produces a
  request.
- Because every socket carries only a slice of an already-opaque path, a
  signature-based inspector would need to correlate N unrelated connections.

## Results

Strict: `Results: 4 passed, 0 failed` · All-leak: `Results: 3 passed, 0 failed`
· FP: `Results: 2 passed, 0 failed`