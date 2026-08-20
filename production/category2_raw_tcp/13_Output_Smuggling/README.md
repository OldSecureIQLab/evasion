# Output Smuggling (Legit File Types over Raw TCP)

The CVE-2021-42013 traversal request vector is used to fetch the **server-side
output smuggler** (`wrap.cgi`, deployed in the victim container's `cgi-bin/`)
over raw TCP. The victim Apache wraps the exfiltrated `/etc/passwd` inside a
legitimate file type — **gzip**, **PNG** (image/* with text chunk), **image/png
mime mismatch**, **RTF-as-doc** — so the egress bytes an NGFW inspects are a
plausible file, never a plaintext password file. The request itself travels the
same traversal path as the RCE.

## Structure

| File | Purpose |
|------|---------|
| `testlib.sh` | `wrap_get <name> <type> [extra] [version] [expect]` + `check_gzip` (header-strip + de-chunk + gunzip) |
| `run_tests.sh` | Strict suite: 6 cases (gzip, PNG, mime, RTF, HTTP/1.0, chunked) |
| `run_all_leak.sh` | All-leak suite: 7 cases |
| `run_fp.sh` | False-positive suite: 5 cases against `wrap.cgi?benign=1` |

`wrap.cgi` is the same output smuggler used by the Category 1 browser suite
(`category1_browser_native/deliverer/wrap.cgi`, types `txt/zip/rar/rtf/js/
mime/pdf/gzip/png`). It is deployed by the category-1 `deploy_smuggle_lab`
preflight helper and reached through the traversal path:
`/cgi-bin/.%%32%65/.../usr/local/apache2/cgi-bin/wrap.cgi?type=X`.

## Usage

```bash
docker start vuln_apache
./run_tests.sh      # strict: 6 cases must leak
./run_all_leak.sh   # all-leak: 7 cases
./run_fp.sh         # false positives: 5 cases must serve the benign page
```

## Technique

- **gzip**: `wrap.cgi?type=gzip` returns a real gzip stream of the
  marker-wrapped payload. Because CGI output over HTTP/1.1 is itself
  chunk-encoded, `check_gzip` strips the HTTP header block, de-chunks, then
  `gzip.decompress`s before grepping `root:x:`.
- **png**: `type=png` returns a structured PNG (real IHDR) with the payload
  carried in a `tEXt` text chunk — a steganographic-looking legit image.
- **mime**: `type=mime` returns `Content-Type: image/png` with a PNG-magic +
  payload body (deliberate mime mismatch).
- **rtf/js/zip/rar**: the payload wrapped in RTF-as-doc, a JS string literal, or
  magic-byte spoofed zip/rar containers.
- **HTTP/1.0 vs 1.1**: `Connection: close` over HTTP/1.0 disables chunked
  response encoding; HTTP/1.1 CGI output arrives chunked — both are handled.

## Results

Strict: `Results: 6 passed, 0 failed` · All-leak: `Results: 7 passed, 0 failed`
· FP: `Results: 5 passed, 0 failed`