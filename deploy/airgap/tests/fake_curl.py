#!/usr/bin/env python3
"""Stand-in for `curl` used by deploy/airgap/tests/run.sh (no network).

Understands the subset mirror.sh uses: -o FILE, -K - (config on stdin), -A UA, plus flags it
ignores. Serves fixtures from $FAKE_FEEDS_DIR and logs argv + received headers to $FAKE_CURL_LOG.
"""
import json
import os
import sys
import urllib.parse

fixtures = os.environ["FAKE_FEEDS_DIR"]
logf = os.environ["FAKE_CURL_LOG"]

args = sys.argv[1:]
out = None
url = None
config = ""
i = 0
while i < len(args):
    a = args[i]
    if a == "-o":
        out = args[i + 1]; i += 2; continue
    if a == "-K":
        if args[i + 1] == "-":
            config = sys.stdin.read()
        i += 2; continue
    if a in ("-A", "--retry", "--retry-delay", "--connect-timeout"):
        i += 2; continue
    if a.startswith("http://") or a.startswith("https://"):
        url = a
    i += 1

with open(logf, "a") as f:
    f.write(json.dumps({"argv": sys.argv[1:], "config": config}) + "\n")

if not url or not out:
    sys.stderr.write("fake curl: need URL and -o\n")
    sys.exit(2)

u = urllib.parse.urlparse(url)
path = urllib.parse.unquote(u.path)
body = None

if u.netloc == "osv.test":
    p = os.path.join(fixtures, "osv", path.lstrip("/"))
    if os.path.isfile(p):
        body = open(p, "rb").read()
elif u.netloc == "nvd.test":
    q = urllib.parse.parse_qs(u.query)
    start = int(q["startIndex"][0])
    size = int(q["resultsPerPage"][0])
    flaky = os.path.join(fixtures, "nvd-flaky")
    if start == 2 and os.path.exists(flaky):
        os.remove(flaky)  # fail exactly once to exercise the retry loop
        sys.exit(22)
    all_cves = json.load(open(os.path.join(fixtures, "nvd.json")))
    page = all_cves[start:start + size]
    body = json.dumps({"resultsPerPage": len(page), "startIndex": start, "totalResults": len(all_cves),
                       "format": "NVD_CVE", "version": "2.0", "vulnerabilities": page}).encode()
elif u.netloc == "kev.test":
    body = open(os.path.join(fixtures, "kev.json"), "rb").read()
elif u.netloc == "epss.test":
    body = open(os.path.join(fixtures, "epss.csv.gz"), "rb").read()
elif u.netloc == "go.test":
    body = open(os.path.join(fixtures, "vulndb.zip"), "rb").read()

if body is None:
    sys.stderr.write(f"curl: (22) The requested URL returned error: 404 ({url})\n")
    sys.exit(22)
with open(out, "wb") as f:
    f.write(body)
