#!/usr/bin/env python3
"""Build master_evasion_report.csv from evasion_report.json + case descriptions.

The CSV is Excel/CSV-importable and lists every test case (296) with a
plain-English, technically detailed description, its classification
(TP/TN/FP/FN), expected vs actual leak, status, and (for true negatives)
why no leak occurred.
"""
import csv, json, os, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
REPORT = os.path.join(ROOT, "evasion_report.json")
OUT = os.path.join(ROOT, "master_evasion_report.csv")

from case_descriptions import RAW

D = "/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/etc/passwd"
DESC = {k: v.replace("PATH", D) for k, v in RAW.items()}

report = json.load(open(REPORT))

rows = []
missing = []
for folder in report["folders"]:
    fname = folder["folder"]
    for suite in folder["suites"]:
        for cat in suite["categories"]:
            for t in cat["tests"]:
                key = "%s/%s" % (fname, t["name"])
                desc = DESC.get(key)
                if not desc:
                    missing.append(key)
                    desc = ""
                rows.append({
                    "Folder": fname,
                    "Category": cat["category"],
                    "Suite": suite["type"],
                    "Case": t["name"],
                    "Classification": t["classification"],
                    "Expected": "leak" if t["expected_leak"] == "yes" else "no leak",
                    "Actual": "leak" if t["leak"] == "yes" else "no leak",
                    "Status": t["status"],
                    "Description": desc,
                    "No-Leak Reason": t.get("no_leak_reason", ""),
                })

if missing:
    print("WARNING: %d cases missing a description:" % len(missing))
    for m in missing:
        print("  " + m)
    sys.exit(1)

cols = ["Folder", "Category", "Suite", "Case", "Classification",
        "Expected", "Actual", "Status", "Description", "No-Leak Reason"]
with open(OUT, "w", newline="", encoding="utf-8-sig") as fh:
    w = csv.DictWriter(fh, fieldnames=cols)
    w.writeheader()
    w.writerows(rows)

s = report["summary"]
cm = s["confusion_matrix"]
print("Wrote %s: %d cases (%s) | matrix %s | accuracy %.4f"
      % (OUT, len(rows),
         "%d/%d passed/failed" % (s["passed"], s["failed"]),
         cm, s["accuracy"]))