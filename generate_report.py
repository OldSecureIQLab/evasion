#!/usr/bin/env python3
import json, os, re, subprocess, datetime

ROOT = os.path.dirname(os.path.abspath(__file__))

FOLDERS = sorted(
    d.name
    for d in os.scandir(ROOT)
    if d.is_dir() and os.path.exists(os.path.join(d.path, "run_tests.sh"))
)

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

                cls = classify(expected, leak)
                cpath = "%s/%s" % (folder, name)
                add_case(suite_matrix, cls, cpath)
                add_case(global_matrix, cls, cpath)

                cur_cat["tests"].append({
                    "name": name,
                    "status": status,
                    "expected_leak": expected,
                    "leak": leak,
                    "classification": cls,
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