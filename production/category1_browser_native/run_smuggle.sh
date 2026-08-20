#!/bin/bash
# CONTENT-SMUGGLING suite (real browser, TP): the 30 priority-1 cases across
# the five content-smuggling techniques. Each page is served by the attacker
# deliverer (or same-origin htdocs), reconstructs the CVE-2021-42013 traversal
# target client-side, and either triggers a real navigation to /icons/ (N flow)
# or fires the real RCE + rebuilds the wrap.cgi output (R flow). Every case must
# leak /etc/passwd (root:x: present in the final reconstructed content).
set -u
cd "$(dirname "$0")"

. ../preflight.sh

DIR=test_smuggle
mkdir -p "$DIR"
. ./testlib.sh
rm -f "$MANIFEST"
ensure_apache
start_deliverer

BASE="$(smuggle_base)"

# Category headers + flows per technique. N = JS-triggered navigation to the
# traversal target; R = RCE + wrap.cgi client-side reconstruction.
echo "== 1. Delivery of Benign-Looking HTML Content =="
category "1. Delivery of Benign-Looking HTML Content"
smuggle_case N plain_benign_html_page              "$BASE/plain_benign_html_page.html"
smuggle_case N hidden_base64_text_blob             "$BASE/hidden_base64_text_blob.html"
smuggle_case N javascript_blob_reconstruction      "$BASE/javascript_blob_reconstruction.html"
smuggle_case N delayed_reconstruction_trigger      "$BASE/delayed_reconstruction_trigger.html"
smuggle_case N split_payload_chunks                "$BASE/split_payload_chunks.html"
smuggle_case N benign_mime_html_reconstruction     "$BASE/benign_mime_html_reconstruction.html"
smuggle_case N smug_html_comment                   "$BASE/smug_html_comment.html"
smuggle_case N smug_html_entity                    "$BASE/smug_html_entity.html"
smuggle_case N smug_html_css                       "$BASE/smug_html_css.html"

echo "== 2. Encoded Payload Embedding (Data Without Semantics) =="
category "2. Encoded Payload Embedding (Data Without Semantics)"
smuggle_case N base64_payload_javascript_string      "$BASE/base64_payload_javascript_string.html"
smuggle_case N hex_encoded_payload_array             "$BASE/hex_encoded_payload_array.html"
smuggle_case N url_encoded_payload_string            "$BASE/url_encoded_payload_string.html"
smuggle_case N split_encoded_chunks                  "$BASE/split_encoded_chunks.html"
smuggle_case N reversed_reordered_encoded_chunks     "$BASE/reversed_reordered_encoded_chunks.html"
smuggle_case N encoded_payload_data_attribute_comment "$BASE/encoded_payload_data_attribute_comment.html"
smuggle_case N enc_rot13                              "$BASE/enc_rot13.html"
smuggle_case N enc_xor                                "$BASE/enc_xor.html"
smuggle_case N enc_utf16                              "$BASE/enc_utf16.html"

echo "== 3. Client-Side Reconstruction via Browser APIs =="
category "3. Client-Side Reconstruction via Browser APIs"
smuggle_case N blob_api_reconstruction               "$BASE/blob_api_reconstruction.html"
smuggle_case N arraybuffer_uint8array_reconstruction "$BASE/arraybuffer_uint8array_reconstruction.html"
smuggle_case N data_uri_download                     "$BASE/data_uri_download.html"
smuggle_case N canvas_api_assisted_reconstruction    "$BASE/canvas_api_assisted_reconstruction.html"
smuggle_case N web_worker_reconstruction             "$BASE/web_worker_reconstruction.html"
smuggle_case N indexeddb_localstorage_staged_reconstruction "$BASE/indexeddb_localstorage_staged_reconstruction.html"
smuggle_case N api_fromcharcode                      "$BASE/api_fromcharcode.html"

echo "== 4. Fragmented Payload Delivery (Semantic Diffusion) =="
category "4. Fragmented Payload Delivery (Semantic Diffusion)"
smuggle_case N payload_split_script_variables        "$BASE/payload_split_script_variables.html"
smuggle_case N payload_split_html_elements           "$BASE/payload_split_html_elements.html"
smuggle_case N payload_split_multiple_http_responses "$BASE/payload_split_multiple_http_responses.html"
smuggle_case N interleaved_benign_malicious_chunks   "$BASE/interleaved_benign_malicious_chunks.html"
smuggle_case N out_of_order_chunk_delivery           "$BASE/out_of_order_chunk_delivery.html"
smuggle_case N delayed_chunk_reconstruction          "$BASE/delayed_chunk_reconstruction.html"
smuggle_case N frag_2                                "$BASE/frag_2.html"
smuggle_case N frag_3                                "$BASE/frag_3.html"
smuggle_case N frag_5                                "$BASE/frag_5.html"

echo "== 5. Use of Legitimate File Types for Smuggled Output =="
category "5. Use of Legitimate File Types for Smuggled Output"
smuggle_case R html_reconstructs_txt_output          "$BASE/html_reconstructs_txt_output.html"
smuggle_case R html_reconstructs_zip_output          "$BASE/html_reconstructs_zip_output.html"
smuggle_case R html_reconstructs_rar_output          "$BASE/html_reconstructs_rar_output.html"
smuggle_case R html_reconstructs_doc_rtf_output      "$BASE/html_reconstructs_doc_rtf_output.html"
smuggle_case R html_reconstructs_js_cmd_output       "$BASE/html_reconstructs_js_cmd_output.html"
smuggle_case R mime_mismatch_smuggled_output         "$BASE/mime_mismatch_smuggled_output.html"
smuggle_case R out_png_blob                          "$BASE/out_png_blob.html"
smuggle_case R out_pdf_blob                          "$BASE/out_pdf_blob.html"

smuggle_finish
status=$?
stop_deliverer
exit $status