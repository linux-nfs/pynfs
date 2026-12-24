#!/usr/bin/env python3
"""Fail if a pynfs JSON report is missing, empty, or records a failure
that is not a known failure of the server under test.

testserver.py exits 0 whatever the test results, so CI gates on the
report written by --json instead.  The totals and the failing tests
go to the log and, when GITHUB_STEP_SUMMARY is set, to the job
summary on the run page.

--known-failures names a directory of entries in the format that
known-failures/README describes.  A failed test that has an entry
does not fail the job.
"""

import argparse
import glob
import json
import os
import sys

# The fields that known-failures/README requires of every entry.
REQUIRED = ("code", "test", "reason", "issue", "fixed")


def load_known(directory, minorversion):
    """Return the entries in @directory that apply to this run, by code.

    A directory that does not exist holds no entries.
    """
    known = {}
    if not directory:
        return known
    for path in sorted(glob.glob(os.path.join(directory, "*.json"))):
        with open(path) as f:
            entry = json.load(f)
        missing = [field for field in REQUIRED if field not in entry]
        if missing:
            raise ValueError("%s: no %s field" % (path, ", ".join(missing)))
        code = entry["code"]
        if code + ".json" != os.path.basename(path):
            raise ValueError("%s: code %s does not match the file name"
                             % (path, code))
        versions = entry.get("conditions", {}).get("minorversion")
        if versions is None:
            known[code] = entry
            continue
        if not isinstance(versions, list):
            raise ValueError("%s: minorversion is not a list" % path)
        if minorversion is None:
            raise ValueError("%s: entry is limited to some minor versions, "
                             "but --minorversion was not given" % path)
        if minorversion in versions:
            known[code] = entry
    return known


def note(message):
    """Print @message and add it to the job summary, if there is one."""
    print(message)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a") as f:
            f.write(message + "\n")


def summarize(data, unexpected, expected, known, now_passing, absent):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    with open(path, "a") as f:
        f.write("| tests | unexpected failures | known failures "
                "| skipped | time |\n")
        f.write("|---|---|---|---|---|\n")
        f.write("| %d | %d | %d | %d | %ds |\n\n" % (
            data["tests"], len(unexpected), len(expected),
            data["skipped"], round(data.get("time", 0))))
        for t in unexpected:
            f.write("- `%s` %s: %s\n" % (t["code"], t["name"],
                                        t["failure"]["message"]))
        for t in expected:
            f.write("- `%s` %s: %s (known failure: %s)\n" % (
                t["code"], t["name"], t["failure"]["message"],
                known[t["code"]]["reason"]))
        for code in now_passing:
            f.write("- `%s` passed, but is listed as a known failure "
                    "with no fix recorded\n" % code)
        for code in absent:
            f.write("- `%s` is listed as a known failure, but the report "
                    "has no such test\n" % code)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", help="report written by --json")
    parser.add_argument("--known-failures", metavar="DIR",
                        help="directory of known-failure entries")
    parser.add_argument("--minorversion", type=int,
                        help="minor version the tests ran with")
    args = parser.parse_args()

    try:
        with open(args.results) as f:
            data = json.load(f)
    except OSError as e:
        print("no results file: %s" % e)
        return 1

    tests = data.get("tests", 0)
    failures = data.get("failures", 0)
    skipped = data.get("skipped", 0)
    print("%d tests, %d failed, %d skipped" % (tests, failures, skipped))

    if tests == 0:
        print("no tests ran")
        return 1

    try:
        known = load_known(args.known_failures, args.minorversion)
    except (OSError, ValueError) as e:
        note("bad known-failure entry: %s" % e)
        return 1
    testcase = data.get("testcase", [])
    failed = [t for t in testcase if "failure" in t]
    if failures != len(failed):
        note("report counts %d failures but lists %d failed tests"
             % (failures, len(failed)))
        return 1
    # An exception's text can end in a newline, which splits the line
    # printed for the test.
    for t in failed:
        t["failure"]["message"] = t["failure"]["message"].strip()
    unexpected = [t for t in failed if t["code"] not in known]
    expected = [t for t in failed if t["code"] in known]
    passed = {t["code"] for t in testcase
              if "failure" not in t and "skipped" not in t}
    # An entry with a fix recorded stays for servers that lack the fix,
    # so a pass there is not news.
    now_passing = sorted(code for code, entry in known.items()
                         if code in passed and not entry.get("fixed"))
    # The report lists every test in the suite, skipped or not, so an
    # entry for a code that is not there names no test.
    codes = {t["code"] for t in testcase}
    absent = sorted(code for code in known if code not in codes)

    for t in unexpected:
        print("FAIL %s %s: %s" % (t["code"], t["name"],
                                  t["failure"]["message"]))
    for t in expected:
        print("KNOWN %s %s: %s (known failure: %s)" % (
            t["code"], t["name"], t["failure"]["message"],
            known[t["code"]]["reason"]))
    for code in now_passing:
        print("PASS %s is listed as a known failure with no fix recorded"
              % code)
    for code in absent:
        print("ABSENT %s is listed as a known failure, but the report "
              "has no such test" % code)
    summarize(data, unexpected, expected, known, now_passing, absent)

    return 1 if unexpected else 0


if __name__ == "__main__":
    sys.exit(main())
