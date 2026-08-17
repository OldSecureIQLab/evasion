# Chunked Transfer Encoding Abuse

Tests exercising **chunked transfer-encoding parsing abuse** against a
vulnerable Apache 2.4.50 container (CVE-2021-42013 path traversal). Every
request is a `POST` to the double-encoded traversal path carrying a
`Transfer-Encoding: chunked` body; verification detects a `/etc/passwd` leak.

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | Shared helpers plus `chunked_case <name> <body-framing> [expect] [te-header-line]` |
| `run_tests.sh` | Strict suite: 42 cases mapped to 5 chunked-abuse categories (leak=yes/no assertions) |
| `run_all_leak.sh` | All-leak suite: 30 cases where every manipulation is Apache-tolerated and leaks `/etc/passwd` |
| `test_chunked/`, `test_chunked_all/` | Per-case response logs (git-ignored) |

## Usage

```bash
docker start vuln_apache   # CVE-2021-42013 lab container, port 8080
./run_tests.sh             # strict: asserts leak=yes|no per case
./run_all_leak.sh          # all-leak: every case must leak /etc/passwd
```

## Category Mapping

### 1. Chunk Size in Different Numeric Representations
`c1_size_decimal` (`4`), `c1_size_hex_lower` (`a`), `c1_size_hex_upper` (`A`),
`c1_size_lead_zero` (`04`), `c1_size_trail_sp` (`4 `), `c1_size_trail_tab` (`4\t`)
→ parsed as hex per RFC 7230 — **leak**.
`c1_size_0x` (`0x4`), `c1_size_plus` (`+4`) → **400, no leak**.

### 2. Chunk Extensions to Hide Payload
`c2_ext_name_value` (`4;foo=bar`), `c2_ext_name_only` (`4;foo`),
`c2_ext_quoted` (`4;foo="bar"`), `c2_ext_multi` (`4;foo=bar;baz=qux`),
`c2_ext_empty_semi` (`4;`), `c2_ext_last_chunk` (`0;done`)
→ chunk extensions are fully accepted, hiding markers in the size line — all **leak**.

### 3. Obfuscated Transfer-Encoding Header Value
`c3_te_upper` (`CHUNKED`), `c3_te_mixed` (`Chunked`), `c3_te_dblspace`
(`  chunked`), `c3_te_tab` (`\tchunked`), `c3_te_trailspace` (`chunked `),
`c3_te_duplicated` (`chunked, chunked`), `c3_te_idn_chunked`
(`identity, chunked`), `c3_te_upper_multi` (`CHUNKED, chunked`)
→ TE token is case/whitespace/duplicate tolerant — all **leak**.
`c3_te_param` (`chunked;foo=bar`), `c3_te_chunked_idn` (`chunked, identity`),
`c3_te_xchunked` (`xchunked`) → **400, no leak**.

### 4. Malformed Chunk Terminator
`c4_term_normal` (`0\r\n\r\n`), `c4_term_extra_crlf` (`0\r\n\r\n\r\n`),
`c4_term_trailer` (trailer headers), `c4_term_multi_trailer` (two trailers),
`c4_term_0_garbage` (bytes after terminator)
→ extra CRLF, trailers and trailing garbage are tolerated — all **leak**.
`c4_term_lf_only` (`0\r\n\n`), `c4_term_no_final` (`0\r\n` then EOF),
`c4_term_trailer_lf` (LF in trailer), `c4_term_missing_crlf`
(`4\r\nABCD0\r\n\r\n`), `c4_term_bare_crlf` (`4\r\nABCD\r\n\r\n`)
→ **400, no leak**.

### 5. Incremental Single Byte Chunks
`c5_single_bytes` (`1\r\nA\r\n1\r\nB\r\n...`), `c5_many_10` (10 single-byte
chunks), `c5_single_ext` (single-byte chunks with extensions),
`c5_multi_byte_last` (`1\r\nA\r\n3\r\nBCD`)
→ streamed tiny chunks accepted — all **leak**.
`c5_size_mismatch` (`1\r\nAB`), `c5_large_last` (`10` hex = 16 bytes with only
10 bytes) → Apache validates declared vs delivered size — **400, no leak**.

## Results

Strict: `Results: 42 passed, 0 failed` · All-leak: `Results: 30 passed, 0 failed`