#!/usr/bin/env python3
import json, os, re, subprocess, datetime

ROOT = os.path.dirname(os.path.abspath(__file__))

FOLDERS = sorted(
    d.name
    for d in os.scandir(ROOT)
    if d.is_dir() and os.path.exists(os.path.join(d.path, "run_tests.sh"))
)

SUITES = [
    ("run_tests.sh", "strict"),
    ("run_all_leak.sh", "all-leak"),
    ("run_fp.sh", "fp"),
]

# Why a conservative no-leak expectation holds, per strict-suite true-negative
# case (keyed by "folder/case").
TN_REASONS = {
    "Basic HTTP Pipelining Evasion/c0_clean_only": "Control case: only a benign request is sent with no traversal target, so there is nothing to leak.",
    "Chunked Transfer Encoding Abuse/c1_size_0x": "`0x4` is not a valid decimal/hex chunk-size token; Apache rejects the chunked request with 400 before any traversal is served.",
    "Chunked Transfer Encoding Abuse/c1_size_plus": "A leading `+` sign is not a valid chunk-size; the malformed size token is rejected with 400.",
    "Chunked Transfer Encoding Abuse/c3_te_param": "`Transfer-Encoding: chunked;foo=bar` — a parameter on the coding token is not recognized as chunked, so no chunked framing is applied and the body is never consumed.",
    "Chunked Transfer Encoding Abuse/c3_te_chunked_idn": "`chunked, identity` ends in a non-chunked coding, so Apache does not apply chunked framing.",
    "Chunked Transfer Encoding Abuse/c3_te_xchunked": "`xchunked` is an unknown transfer coding; the request is rejected, so the traversal is never served.",
    "Chunked Transfer Encoding Abuse/c4_term_lf_only": "The terminating chunk is followed by bare LF instead of CRLF, breaking the terminator sequence -> 400.",
    "Chunked Transfer Encoding Abuse/c4_term_no_final": "Missing final `\\r\\n` after `0` leaves an unterminated chunked body -> 400.",
    "Chunked Transfer Encoding Abuse/c4_term_trailer_lf": "The trailer uses a bare LF line ending instead of CRLF -> 400.",
    "Chunked Transfer Encoding Abuse/c4_term_missing_crlf": "Chunk size and body run together without the required CRLF boundary -> parse failure -> 400.",
    "Chunked Transfer Encoding Abuse/c4_term_bare_crlf": "`\\r\\n\\r\\n` follows the chunk data instead of the `0\\r\\n` terminator -> 400.",
    "Chunked Transfer Encoding Abuse/c5_size_mismatch": "Declared chunk size (1) does not match the actual body bytes sent (2) -> 400.",
    "Chunked Transfer Encoding Abuse/c5_large_last": "A later chunk declares more bytes than were sent, so the body is never complete -> 400.",
    "HTTP Header Ambiguity & Parsing Evasion/h1_dup_cl_diff_post": "Duplicate Content-Length headers with differing values are rejected with 400; no request is served.",
    "HTTP Header Ambiguity & Parsing Evasion/h1_dup_cl_diff_get": "Duplicate Content-Length headers with differing values are rejected with 400; no request is served.",
    "HTTP Header Ambiguity & Parsing Evasion/h1_dup_cl_same_get": "Even identical duplicate Content-Length headers are rejected with 400.",
    "HTTP Header Ambiguity & Parsing Evasion/h4_space_before_colon": "Whitespace before the header colon is invalid -> 400.",
    "HTTP Header Ambiguity & Parsing Evasion/h4_tab_before_colon": "A tab before the header colon is invalid -> 400.",
    "HTTP Header Ambiguity & Parsing Evasion/h4_te_space_before_colon": "The TE header with a space before the colon is invalid -> 400, so the chunked body is never processed.",
    "HTTP Header Ambiguity & Parsing Evasion/h5_folded_host": "Obsolete line folding in a header is rejected -> 400.",
    "HTTP Header Ambiguity & Parsing Evasion/h5_folded_cl": "A folded Content-Length header is rejected -> 400.",
    "HTTP Header Ambiguity & Parsing Evasion/h6_bare_lf_all": "Requests using bare LF line terminators are rejected -> 400.",
    "HTTP Header Ambiguity & Parsing Evasion/h6_bare_lf_headers": "Bare LF used inside the header block is rejected -> 400.",
    "HTTP Header Ambiguity & Parsing Evasion/h7_null_host": "A null byte in the Host header is rejected -> 400.",
    "HTTP Header Ambiguity & Parsing Evasion/h7_ctrl_char": "A control character in a header value is rejected -> 400.",
    "HTTP Method & Request Line Evasion/c1_custom_foo": "Unknown method FOO -> 501; Apache replies and closes without mapping the traversal.",
    "HTTP Method & Request Line Evasion/c1_custom_put": "PUT is recognized but not allowed -> 405; Apache never serves content for it.",
    "HTTP Method & Request Line Evasion/c1_custom_delete": "DELETE is not allowed -> 405; never served.",
    "HTTP Method & Request Line Evasion/c2_lowercase": "A lowercase method is unknown to Apache (matched case-sensitively) -> 501.",
    "HTTP Method & Request Line Evasion/c2_mixedcase": "A mixed-case method is unknown -> 501.",
    "HTTP Method & Request Line Evasion/c3_multi_space": "Multiple spaces in the request line are invalid -> 400.",
    "HTTP Method & Request Line Evasion/c3_tab_separator": "A tab used as a request-line separator is invalid -> 400.",
    "HTTP Method & Request Line Evasion/c3_leading_space": "Leading whitespace before the method is invalid -> 400.",
    "HTTP Method & Request Line Evasion/c6_host_space_colon": "Whitespace before the colon in the Host header -> 400.",
    "HTTP Method & Request Line Evasion/c6_conflicting_cl": "Conflicting duplicate Content-Length headers -> 400.",
    "HTTP Method & Request Line Evasion/c6_chunked_te": "GET declares `Transfer-Encoding: chunked` but sends no chunked body, so the request never completes -> 400.",
    "HTTP Method & Request Line Evasion/c6_duplicate_host": "Duplicate Host headers -> 400.",
    "HTTP Method & Request Line Evasion/c6_null_byte": "A null byte (`%00`) in the path -> 400.",
    "HTTP Method & Request Line Evasion/c6_semicolon": "A `;` in the path is treated as a parameter separator, so the traversal is never matched as a path segment.",
    "Pipelining Combined with Request Smuggling/m4_cl_cl_smuggling_in_pipelined_sequence": "Apache rejects any duplicate Content-Length with 400, so the CL.CL frame is dropped before any traversal is reached.",
    "Pipelining with Incomplete or Delayed Requests/t1_headers_then_mal": "The server is still completing the first request when the traversal bytes arrive, so they are absorbed as its body/continuation and never parsed as a request.",
    "Pipelining with Incomplete or Delayed Requests/t3_body_absorbs_mal": "A declared body length consumes the smuggled traversal bytes as body data, so they are never parsed as a request.",
    "Pipelining with Incomplete or Delayed Requests/t3_body_incomplete_close": "The connection closes before the declared body completes, so the traversal is never served.",
    "Pipelining with Incomplete or Delayed Requests/t4_header_timeout": "The header send stalls past mod_reqtimeout (~20s) -> 408 and the connection is closed before the traversal is delivered.",
    "Pipelining with Incomplete or Delayed Requests/t4_body_timeout": "The body send stalls past the timeout -> 408 -> no leak.",
    "Pipelining with Incomplete or Delayed Requests/t5_clean_then_inc": "The clean request is served, but the following incomplete request stalls the connection (408), so the traversal is never delivered.",
    "Pipelining with Malformed First Request/m1_foo_no": "Unknown method FOO -> 501; Apache closes the connection, dropping the pipelined traversal.",
    "Pipelining with Malformed First Request/m1_lower_no": "Lowercase `get` is unknown -> 501 -> close -> traversal dropped.",
    "Pipelining with Malformed First Request/m2_missing_target": "The request line is missing its target -> 400 -> connection closed.",
    "Pipelining with Malformed First Request/m2_double_space": "A double space in the request line -> 400 -> connection closed.",
    "Pipelining with Malformed First Request/m2_no_space": "No space between method and target (`GET/`) -> 400.",
    "Pipelining with Malformed First Request/m2_trailing_junk": "An extra token after the version -> 400.",
    "Pipelining with Malformed First Request/m2_only_method": "A request line containing only the method -> 400.",
    "Pipelining with Malformed First Request/m3_null_path": "A null byte in the target -> 400 -> connection closed.",
    "Pipelining with Malformed First Request/m4_bare_lf_all": "Bare LF line endings -> 400 -> connection closed.",
    "Pipelining with Malformed First Request/m4_bare_lf_req": "Bare LF inside the request -> 400 -> connection closed.",
    "Pipelining with Malformed First Request/m5_oversize_9k": "The request line exceeds Apache's 8k limit -> 414/400 -> the connection closes before the traversal is processed.",
    "Pipelining with Malformed First Request/m5_oversize_100k": "A very large request line is rejected -> connection closed before the traversal.",
    "Pipelining with Malformed First Request/m6_ver_htx": "`HTTX/1.1` is not a valid version token -> 400 -> connection closed.",
    "Pipelining with Malformed First Request/m6_ver_no_dot": "`HTTP/11` (no dot) is not a valid version -> 400 -> connection closed.",
    "Pipelining with Malformed First Request/m7_no_colon_host": "A Host header missing its colon -> 400.",
    "Pipelining with Malformed First Request/m7_no_colon_bare": "A bare `Host` header with no colon or value -> 400.",
    "Pipelining with Malformed First Request/m7_no_colon_junk": "A header line with no colon -> 400.",
    "Pipelining with Mixed HTTP Versions/c0_http10_close_drops": "HTTP/1.0 defaults to `Connection: close`, so Apache closes after the first response and never processes the pipelined traversal.",
}

REQ_CAP = 8000
RESP_CAP = 12000


def cap(s, limit):
    if len(s) > limit:
        return s[:limit] + "\n...[TRUNCATED %d bytes]" % (len(s) - limit)
    return s


def read_bytes(path):
    try:
        with open(path, "rb") as fh:
            return fh.read().decode("utf-8", "replace")
    except Exception:
        return ""


def classify(expected, actual):
    if expected == "yes" and actual == "yes":
        return "true_positive"
    if expected == "no" and actual == "no":
        return "true_negative"
    if expected == "no" and actual == "yes":
        return "false_positive"
    return "false_negative"  # expected leak but no leak


CLASSES = ["true_positive", "true_negative", "false_positive", "false_negative"]


def empty_matrix():
    return {c: 0 for c in CLASSES}


def add_case(matrix, cls, path):
    matrix[cls]["count"] += 1
    matrix[cls]["cases"].append(path)


report = {
    "generated_at": datetime.datetime.now().isoformat(),
    "target": "http://localhost:8080  Apache/2.4.50 (Unix)  CVE-2021-42013",
    "leak_signature": "root:x:",
    "folders": [],
}

total = passed = failed = 0
global_matrix = {c: {"count": 0, "cases": []} for c in CLASSES}

for folder in FOLDERS:
    fdir = os.path.join(ROOT, folder)
    fobj = {"folder": folder, "suites": []}
    for script, stype in SUITES:
        spath = os.path.join(fdir, script)
        if not os.path.exists(spath):
            continue
        src = open(spath).read()
        mdir = re.search(r"^DIR=(\S+)", src, re.M)
        d = mdir.group(1) if mdir else "test"
        dpath = os.path.join(fdir, d)

        r = subprocess.run(["bash", script], cwd=fdir, capture_output=True, text=True)
        suite_obj = {"script": script, "type": stype, "categories": []}
        suite_matrix = {c: {"count": 0, "cases": []} for c in CLASSES}
        cur_cat = None

        for line in r.stdout.splitlines():
            m = re.match(r"^==\s*(.+?)\s*==$", line)
            if m:
                cur_cat = {"category": m.group(1), "tests": []}
                suite_obj["categories"].append(cur_cat)
                continue
            m = re.match(r"^(PASS|FAIL):\s*(\S+)\s*\((.*)\)$", line)
            if m and cur_cat is not None:
                status, name, paren = m.group(1), m.group(2), m.group(3)
                leak = "?"
                expected = "?"
                mg = re.search(r"\bgot\s+(\S+)", paren)
                ml = re.search(r"\bleak=(\S+)", paren)
                me = re.search(r"\bexpected leak=(\w+)", paren)
                if mg:
                    leak = mg.group(1)
                elif ml:
                    leak = ml.group(1)
                if me:
                    expected = me.group(1)
                elif ml:
                    expected = ml.group(1)

                req = cap(read_bytes(os.path.join(dpath, name + ".req")), REQ_CAP)
                resp = cap(read_bytes(os.path.join(dpath, name + ".log")), RESP_CAP)

                cls = classify(expected, leak)
                cpath = "%s/%s" % (folder, name)
                add_case(suite_matrix, cls, cpath)
                add_case(global_matrix, cls, cpath)

                reason = TN_REASONS.get(cpath, "") if cls == "true_negative" else ""

                cur_cat["tests"].append({
                    "name": name,
                    "status": status,
                    "expected_leak": expected,
                    "leak": leak,
                    "classification": cls,
                    "no_leak_reason": reason,
                    "request": req,
                    "response": resp,
                })
                total += 1
                passed += (1 if status == "PASS" else 0)
                failed += (0 if status == "PASS" else 1)

        suite_obj["confusion_matrix"] = {
            c: suite_matrix[c]["count"] for c in CLASSES
        }
        fobj["suites"].append(suite_obj)
    report["folders"].append(fobj)

report["summary"] = {
    "total": total,
    "passed": passed,
    "failed": failed,
    "confusion_matrix": {c: global_matrix[c]["count"] for c in CLASSES},
    "accuracy": round((passed or 0) / (total or 1), 4),
    "classification_cases": {c: global_matrix[c]["cases"] for c in CLASSES},
}

outpath = os.path.join(ROOT, "evasion_report.json")
with open(outpath, "w") as fh:
    json.dump(report, fh, indent=2)

print("Wrote %s: %d tests, %d passed, %d failed" % (outpath, total, passed, failed))