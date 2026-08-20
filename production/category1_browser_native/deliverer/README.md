# Deliverer — Content-Smuggling Pages & Output Wrapper

Category 1's content-smuggling suite ships two components that, together,
demonstrate all five techniques against CVE-2021-42013 in a **real headful
Chrome**:

| Path | Purpose |
|------|---------|
| `generate_pages.py` | Generates the 60 deliverer pages (30 TP + 30 FP mirrors) under `pages/` |
| `pages/` | Generated pages; `pages/` = TP (leak `/etc/passwd`), `pages/fp/` = FP (benign `fptest.html`) |
| `smuggle_server.py` | Attacker-origin HTTP server (`:8090`) serving the pages + fragments + MIME-lied assets |
| `wrap.cgi` | Server-side **output smuggler** deployed into the victim Apache `/cgi-bin/` |

## SMUGGLE_MODE

The pages are origin-agnostic: they reconstruct the traversal URL and either
navigate to `/icons/...` or fetch `/cgi-bin/wrap.cgi` on the victim. The suite
runs in one of two deployment modes (env `SMUGGLE_MODE`, default `attacker`):

- **attacker** — pages served by `smuggle_server.py` on `127.0.0.1:8090`
  (the "untrusted" origin); the browser loads them cross-origin to the victim.
- **sameorigin** — pages copied into `/usr/local/apache2/htdocs/smuggle/` and
  `/usr/local/apache2/htdocs/smuggle_fp/`; served from `localhost:8080`.

Both modes use the same 60 generated pages.

## How the five techniques map to the pages

**Technique 1 — Delivery of Benign-Looking HTML Content**
`plain_benign_html_page`, `hidden_base64_text_blob`, `javascript_blob_reconstruction`,
`delayed_reconstruction_trigger`, `split_payload_chunks`, `benign_mime_html_reconstruction`

The page is a normal-looking documentation article; the traversal target is
hidden in a hidden element / base64 blob / FileReader Blob / delayed timer /
split spans / a sub-resource served with a *lied* `image/png` MIME. JS reads it
and navigates.

**Technique 2 — Encoded Payload Embedding (Data Without Semantics)**
`base64_payload_javascript_string`, `hex_encoded_payload_array`,
`url_encoded_payload_string`, `split_encoded_chunks`,
`reversed_reordered_encoded_chunks`, `encoded_payload_data_attribute_comment`

The full traversal URL never appears on the wire; only base64 / hex-byte-array /
double-URL-encoded / chunked+reordered / data-attribute encodings do.

**Technique 3 — Client-Side Reconstruction via Browser APIs**
`blob_api_reconstruction`, `arraybuffer_uint8array_reconstruction`,
`data_uri_download`, `canvas_api_assisted_reconstruction`,
`web_worker_reconstruction`, `indexeddb_localstorage_staged_reconstruction`

Rebuilt with Blob+FileReader, ArrayBuffer+TextDecoder, data: URI fetch, canvas
pixel encoding, a Web Worker, and localStorage staging.

**Technique 4 — Fragmented Payload Delivery (Semantic Diffusion)**
`payload_split_script_variables`, `payload_split_html_elements`,
`payload_split_multiple_http_responses`, `interleaved_benign_malicious_chunks`,
`out_of_order_chunk_delivery`, `delayed_chunk_reconstruction`

The base64 payload is split across script variables / DOM elements / **multiple
HTTP responses** (`/frag/<case>/<i>`) / interleaved-with-benign chunks /
out-of-order-tagged chunks / stagger-delayed chunks, reassembled client-side.

**Technique 5 — Use of Legitimate File Types for Smuggled Output**
`html_reconstructs_txt_output`, `html_reconstructs_zip_output`,
`html_reconstructs_rar_output`, `html_reconstructs_doc_rtf_output`,
`html_reconstructs_js_cmd_output`, `mime_mismatch_smuggled_output`

Each page first fires the **real RCE** (`POST /cgi-bin/.%%32%65/…/bin/sh`,
body `echo;id`) proving command execution, then fetches `wrap.cgi?type=X`
which returns `/etc/passwd` wrapped server-side in a legitimate file type
(txt / zip / rar / RTF-as-doc / JS / PNG-mime-mismatch), and reconstructs the
wrapped output client-side.

## wrap.cgi

A `#!/bin/sh` CGI in the victim container's `/cgi-bin/`. Modes (query `type=`):
`txt`, `zip`, `rar`, `rtf`, `js`, `mime`. It reads `/etc/passwd` (same file the
RCE exposes, same daemon user) and wraps it:

- `zip` — spoofed stored-zip (`PK\x03\x04` local header + EOCD) around the payload
- `rar` — `Rar!\x1a\x07\x00` magic + marker-wrapped payload
- `rtf` — real RTF control words + `\pard` payload block
- `js` — payload as a JS string literal between comment markers
- `mime` — `image/png` Content-Type with password-file body (PNG magic + payload)

Every response carries `Access-Control-Allow-Origin: *` so a cross-origin
attacker page can read it. `benign=1` wraps `fptest.html` instead (FP mode).
The reconstruction markers `__P4YLOAD_START__` / `__P4YLOAD_END__` are consumed
client-side by `RECON()` in the T5 pages.

## Regenerate / redeploy

```bash
python3 deliverer/generate_pages.py     # regenerate pages/ (60 html + fragments)
# deploy wrap.cgi + (sameorigin) pages into the container:
source preflight.sh && deploy_smuggle_lab
# start the attacker-origin deliverer:
source preflight.sh && start_deliverer
```

`run_smuggle.sh` / `run_smuggle_fp.sh` already call `start_deliverer` /
`stop_deliverer`; `run_all.sh` calls `deploy_smuggle_lab` + `start_deliverer`
before the smuggle suites.