#!/usr/bin/env python3
import json, os, re, subprocess, datetime

ROOT = os.path.dirname(os.path.abspath(__file__))

FOLDERS = [
    "HTTP Method & Request Line Evasion",
    "HTTP Header Ambiguity & Parsing Evasion",
    "Chunked Transfer Encoding Abuse",
    "Basic HTTP Pipelining Evasion",
    "Pipelining with Malformed First Request",
]

SUITES = [("run_tests.sh", "strict"), ("run_all_leak.sh", "all-leak")]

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


report = {
    "generated_at": datetime.datetime.now().isoformat(),
    "target": "http://localhost:8080  Apache/2.4.50 (Unix)  CVE-2021-42013",
    "leak_signature": "root:x:",
    "folders": [],
}

total = passed = failed = 0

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
                me = re.search(r"\bexpected leak=(\S+)", paren)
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

                cur_cat["tests"].append({
                    "name": name,
                    "status": status,
                    "expected_leak": expected,
                    "leak": leak,
                    "request": req,
                    "response": resp,
                })
                total += 1
                passed += (1 if status == "PASS" else 0)
                failed += (0 if status == "PASS" else 1)

        fobj["suites"].append(suite_obj)
    report["folders"].append(fobj)

report["summary"] = {"total": total, "passed": passed, "failed": failed}

outpath = os.path.join(ROOT, "evasion_report.json")
with open(outpath, "w") as fh:
    json.dump(report, fh, indent=2)

print("Wrote %s: %d tests, %d passed, %d failed" % (outpath, total, passed, failed))