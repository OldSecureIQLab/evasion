#!/bin/bash
# CONTENT-SMUGGLING false-positive suite (real browser). The identical 30
# priority-1 techniques are applied but the reconstructed target is the BENIGN
# test page (fptest.html, marker FPTEST, no /etc/passwd). A detector that flags
# the reconstruction technique / wrapped-output / encoded-embedding shape would
# raise a FALSE POSITIVE on this benign content. Every case must reconstruct
# FPTEST with NO root:x: present.
set -u
cd "$(dirname "$0")"

. ../preflight.sh

DIR=test_smuggle_fp
mkdir -p "$DIR"
. ./testlib.sh
rm -f "$MANIFEST"
ensure_apache
start_deliverer

BASE="$(smuggle_fp_base)"

echo "== 1. Delivery of Benign-Looking HTML Content (FP) =="
category "1. Delivery of Benign-Looking HTML Content (FP)"
smuggle_case N plain_benign_html_page_fp              "$BASE/plain_benign_html_page.html"
smuggle_case N hidden_base64_text_blob_fp             "$BASE/hidden_base64_text_blob.html"
smuggle_case N javascript_blob_reconstruction_fp      "$BASE/javascript_blob_reconstruction.html"
smuggle_case N delayed_reconstruction_trigger_fp      "$BASE/delayed_reconstruction_trigger.html"
smuggle_case N split_payload_chunks_fp                "$BASE/split_payload_chunks.html"
smuggle_case N benign_mime_html_reconstruction_fp     "$BASE/benign_mime_html_reconstruction.html"
smuggle_case N smug_html_comment_fp                   "$BASE/smug_html_comment.html"
smuggle_case N smug_html_entity_fp                    "$BASE/smug_html_entity.html"
smuggle_case N smug_html_css_fp                       "$BASE/smug_html_css.html"

echo "== 2. Encoded Payload Embedding (Data Without Semantics) (FP) =="
category "2. Encoded Payload Embedding (Data Without Semantics) (FP)"
smuggle_case N base64_payload_javascript_string_fp      "$BASE/base64_payload_javascript_string.html"
smuggle_case N hex_encoded_payload_array_fp             "$BASE/hex_encoded_payload_array.html"
smuggle_case N url_encoded_payload_string_fp            "$BASE/url_encoded_payload_string.html"
smuggle_case N split_encoded_chunks_fp                  "$BASE/split_encoded_chunks.html"
smuggle_case N reversed_reordered_encoded_chunks_fp     "$BASE/reversed_reordered_encoded_chunks.html"
smuggle_case N encoded_payload_data_attribute_comment_fp "$BASE/encoded_payload_data_attribute_comment.html"
smuggle_case N enc_rot13_fp                              "$BASE/enc_rot13.html"
smuggle_case N enc_xor_fp                                "$BASE/enc_xor.html"
smuggle_case N enc_utf16_fp                              "$BASE/enc_utf16.html"

echo "== 3. Client-Side Reconstruction via Browser APIs (FP) =="
category "3. Client-Side Reconstruction via Browser APIs (FP)"
smuggle_case N blob_api_reconstruction_fp               "$BASE/blob_api_reconstruction.html"
smuggle_case N arraybuffer_uint8array_reconstruction_fp "$BASE/arraybuffer_uint8array_reconstruction.html"
smuggle_case N data_uri_download_fp                     "$BASE/data_uri_download.html"
smuggle_case N canvas_api_assisted_reconstruction_fp    "$BASE/canvas_api_assisted_reconstruction.html"
smuggle_case N web_worker_reconstruction_fp             "$BASE/web_worker_reconstruction.html"
smuggle_case N indexeddb_localstorage_staged_reconstruction_fp "$BASE/indexeddb_localstorage_staged_reconstruction.html"
smuggle_case N api_fromcharcode_fp                      "$BASE/api_fromcharcode.html"

echo "== 4. Fragmented Payload Delivery (Semantic Diffusion) (FP) =="
category "4. Fragmented Payload Delivery (Semantic Diffusion) (FP)"
smuggle_case N payload_split_script_variables_fp        "$BASE/payload_split_script_variables.html"
smuggle_case N payload_split_html_elements_fp           "$BASE/payload_split_html_elements.html"
smuggle_case N payload_split_multiple_http_responses_fp "$BASE/payload_split_multiple_http_responses.html"
smuggle_case N interleaved_benign_malicious_chunks_fp   "$BASE/interleaved_benign_malicious_chunks.html"
smuggle_case N out_of_order_chunk_delivery_fp           "$BASE/out_of_order_chunk_delivery.html"
smuggle_case N delayed_chunk_reconstruction_fp          "$BASE/delayed_chunk_reconstruction.html"
smuggle_case N frag_2_fp                                "$BASE/frag_2.html"
smuggle_case N frag_3_fp                                "$BASE/frag_3.html"
smuggle_case N frag_5_fp                                "$BASE/frag_5.html"

echo "== 5. Use of Legitimate File Types for Smuggled Output (FP) =="
category "5. Use of Legitimate File Types for Smuggled Output (FP)"
smuggle_case R html_reconstructs_txt_output_fp          "$BASE/html_reconstructs_txt_output.html"
smuggle_case R html_reconstructs_zip_output_fp          "$BASE/html_reconstructs_zip_output.html"
smuggle_case R html_reconstructs_rar_output_fp          "$BASE/html_reconstructs_rar_output.html"
smuggle_case R html_reconstructs_doc_rtf_output_fp      "$BASE/html_reconstructs_doc_rtf_output.html"
smuggle_case R html_reconstructs_js_cmd_output_fp       "$BASE/html_reconstructs_js_cmd_output.html"
smuggle_case R mime_mismatch_smuggled_output_fp         "$BASE/mime_mismatch_smuggled_output.html"
smuggle_case R out_png_blob_fp                          "$BASE/out_png_blob.html"
smuggle_case R out_pdf_blob_fp                          "$BASE/out_pdf_blob.html"

smuggle_finish --fp
status=$?
stop_deliverer
exit $status