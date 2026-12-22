#!/usr/bin/env bash
# Hermetic tests for deploy/airgap/{mirror,load}.sh: no network, no cluster.
# A fake `curl` (fake_curl.py) serves generated fixtures.
#   deploy/airgap/tests/run.sh
# Requires: bash 4+, jq, python3, gzip, tar, sha256sum/shasum.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
airgap="$(cd "$here/.." && pwd)"
t="$(mktemp -d)"
trap 'rm -rf "$t"' EXIT

pass=0
ok() { pass=$((pass + 1)); printf 'ok   %s\n' "$*"; }
fail() { printf 'FAIL %s\n' "$*" >&2; exit 1; }
expect_fail() { # description, command...
  local d="$1"; shift
  if "$@" >"$t/expect.log" 2>&1; then fail "$d: expected failure"; fi
  ok "$d"
}

# ------------------------------------------------------------------ fixtures
fx="$t/fixtures"
mkdir -p "$fx/osv/npm" "$fx/osv/PyPI" "$fx/osv/Red Hat" "$t/bin"
python3 -I - "$fx" <<'PY'
import gzip, json, os, sys, zipfile
fx = sys.argv[1]
def osv_zip(eco, ids):
    with zipfile.ZipFile(os.path.join(fx, "osv", eco, "all.zip"), "w") as z:
        for i in ids:
            z.writestr(f"{i}.json", json.dumps({"id": i, "affected": [{"package": {"ecosystem": eco}}]}))
osv_zip("npm", ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"])
osv_zip("PyPI", ["PYSEC-2024-1"])
osv_zip("Red Hat", ["RHSA-2024:0001"])
os.makedirs(os.path.join(fx, "osv", "Go"), exist_ok=True)
osv_zip("Go", ["GO-2024-0001"])
open(os.path.join(fx, "osv", "ecosystems.txt"), "w").write("npm\nPyPI\nRed Hat\nGo\n")
json.dump([{"cve": {"id": f"CVE-2024-000{i}"}} for i in range(5)], open(os.path.join(fx, "nvd.json"), "w"))
json.dump({"catalogVersion": "2026.11.27", "count": 1, "vulnerabilities": [{"cveID": "CVE-2024-0001"}]}, open(os.path.join(fx, "kev.json"), "w"))
with gzip.open(os.path.join(fx, "epss.csv.gz"), "wt") as f:
    f.write("#model_version:v2025.03.14,score_date:2026-11-28T00:00:00Z\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9\nCVE-2024-0002,0.1,0.4\n")
with zipfile.ZipFile(os.path.join(fx, "vulndb.zip"), "w") as z:
    z.writestr("index/db.json", json.dumps({"modified": "2026-11-27T00:00:00Z"}))
    z.writestr("index/modules.json", "[]")
    z.writestr("ID/GO-2024-0001.json", json.dumps({"id": "GO-2024-0001"}))
PY
cp "$here/fake_curl.py" "$t/bin/curl"
chmod +x "$t/bin/curl"

export PATH="$t/bin:$PATH" FAKE_FEEDS_DIR="$fx" FAKE_CURL_LOG="$t/curl.log"
export OSV_BASE_URL=https://osv.test NVD_API_URL=https://nvd.test/rest/json/cves/2.0 \
       KEV_URL=https://kev.test/kev.json EPSS_URL=https://epss.test/epss.csv.gz GOVULNDB_URL=https://go.test/vulndb.zip \
       NVD_PAGE_SIZE=2 NVD_SLEEP=0 NVD_RETRY_BASE=0
secret="test-nvd-key-$(date +%s)"
printf '%s\n' "$secret" > "$t/nvd.key"
touch "$fx/nvd-flaky"

# ------------------------------------------------------------------ mirror
"$airgap/mirror.sh" --out "$t/out" --date 20261128 --ecosystems "npm,PyPI,Red Hat" --nvd-api-key-file "$t/nvd.key" 2> "$t/mirror.log" \
  || { cat "$t/mirror.log"; fail "mirror.sh"; }
b="$t/out/cvecatcher-feeds-20261128"
[[ -f "$b.tar" && -f "$b.tar.sha256" ]] || fail "archive + sha256 written"
ok "mirror writes dated archive + sha256"
for f in osv/npm/all.zip osv/PyPI/all.zip "osv/Red Hat/all.zip" osv/ecosystems.txt kev/known_exploited_vulnerabilities.json \
         epss/epss_scores-current.csv.gz govulndb/vulndb.zip manifest.json SHA256SUMS \
         nvd/cves-0000000.json.gz nvd/cves-0000002.json.gz nvd/cves-0000004.json.gz; do
  [[ -f "$b/$f" ]] || fail "bundle file $f"
done
[[ ! -e "$b/nvd/cves-0000006.json.gz" ]] || fail "NVD pagination stops at totalResults"
ok "bundle layout (OSV per ecosystem, 3 NVD pages, KEV, EPSS, Go vulndb)"
n="$(for p in "$b"/nvd/*.json.gz; do gzip -dc "$p"; done | jq -s 'map(.vulnerabilities | length) | add')"
[[ "$n" == 5 ]] || fail "NVD record count $n"
ok "NVD pages hold all 5 records (with one retried failure)"
jq -e '.format == "cvecatcher-feeds/v1" and .bundleId == "cvecatcher-feeds-20261128"
       and ([.sources[] | select(.name == "nvd")][0].records == 5)
       and ([.sources[] | select(.name == "osv:npm")][0].records == (if .sources[0].records == -1 then -1 else 2 end))
       and ([.sources[] | select(.name == "kev")][0].records == 1)
       and ([.sources[] | select(.name == "epss")][0].records == 2)' "$b/manifest.json" >/dev/null || fail "manifest content"
ok "manifest.json records sources and counts"
(cd "$b" && if command -v sha256sum >/dev/null; then sha256sum -c --quiet SHA256SUMS; else shasum -a 256 -c --quiet SHA256SUMS; fi) || fail "SHA256SUMS verifies with sha256sum -c"
[[ "$(wc -l < "$b/SHA256SUMS")" -eq 11 ]] || fail "SHA256SUMS covers 11 files"
ok "SHA256SUMS covers every file"
grep -q "$secret" "$t/mirror.log" && fail "NVD key leaked to logs"
jq -e --arg s "$secret" 'select(.argv | tostring | contains($s))' "$t/curl.log" >/dev/null && fail "NVD key visible in curl argv"
jq -se --arg s "$secret" '[.[] | select(.config | contains("apiKey: " + $s))] | length == 4' "$t/curl.log" >/dev/null || fail "NVD key sent as header on every NVD request"
ok "NVD key sent via curl config (header), never in argv or logs"

expect_fail "mirror refuses an existing bundle" "$airgap/mirror.sh" --out "$t/out" --date 20261128 --skip osv,nvd,kev,epss,govulndb
expect_fail "mirror rejects unknown OSV ecosystems" "$airgap/mirror.sh" --out "$t/out2" --date 20261127 --ecosystems Nope --skip nvd
expect_fail "mirror rejects a bad date" "$airgap/mirror.sh" --out "$t/out2" --date 2026-11-27
"$airgap/mirror.sh" --out "$t/out3" --date 20261129 --skip nvd,kev,epss,govulndb --ecosystems all --no-tar 2>/dev/null
[[ -f "$t/out3/cvecatcher-feeds-20261129/osv/Red Hat/all.zip" && ! -e "$t/out3/cvecatcher-feeds-20261129.tar" ]] || fail "--ecosystems all / --no-tar"
[[ -f "$t/out3/cvecatcher-feeds-20261129/osv/Go/all.zip" ]] || fail "--ecosystems all mirrors every listed ecosystem"
ok "--ecosystems all + --skip + --no-tar"

# ------------------------------------------------------------------ load
"$airgap/load.sh" "$b.tar" --verify-only 2>/dev/null || fail "verify-only"
ok "load --verify-only accepts a good archive"
"$airgap/load.sh" "$b.tar" --dest "$t/feeds" 2>/dev/null || fail "load --dest"
[[ "$(readlink "$t/feeds/current")" == "bundles/cvecatcher-feeds-20261128" ]] || fail "current symlink"
[[ -f "$t/feeds/current/govulndb/index/db.json" && -f "$t/feeds/current/govulndb/ID/GO-2024-0001.json" ]] || fail "govulndb unpacked"
[[ -f "$t/feeds/current/osv-scanner/npm/all.zip" ]] || fail "osv-scanner layout symlink"
ok "load --dest installs bundle, unpacks Go vulndb, links osv-scanner layout, switches current"
expect_fail "load refuses to install the same bundle twice" "$airgap/load.sh" "$b.tar" --dest "$t/feeds"

# a second, newer bundle switches current; --keep prunes
cp -R "$b" "$t/b2"; mv "$t/b2" "$t/cvecatcher-feeds-20261201"
jq '.bundleId = "cvecatcher-feeds-20261201" | .bundleDate = "20261201"' "$b/manifest.json" > "$t/cvecatcher-feeds-20261201/manifest.json"
(cd "$t/cvecatcher-feeds-20261201" && find . -type f ! -name SHA256SUMS | sed 's#^\./##' | LC_ALL=C sort \
  | while IFS= read -r f; do if command -v sha256sum >/dev/null; then sha256sum "$f"; else shasum -a 256 "$f"; fi; done > SHA256SUMS)
"$airgap/load.sh" "$t/cvecatcher-feeds-20261201" --dest "$t/feeds" --keep 1 2>/dev/null || fail "load newer directory bundle"
[[ "$(readlink "$t/feeds/current")" == "bundles/cvecatcher-feeds-20261201" && ! -e "$t/feeds/bundles/cvecatcher-feeds-20261128" ]] || fail "switch + prune"
ok "newer bundle switches current; --keep 1 prunes the old one"

# tampering
cp -R "$b" "$t/tamper1"; mv "$t/tamper1" "$t/x1"; mkdir -p "$t/t1"; mv "$t/x1" "$t/t1/cvecatcher-feeds-20261128"
echo '{}' > "$t/t1/cvecatcher-feeds-20261128/kev/known_exploited_vulnerabilities.json"
expect_fail "load rejects a modified file" "$airgap/load.sh" "$t/t1/cvecatcher-feeds-20261128" --verify-only
mkdir -p "$t/t2"; cp -R "$b" "$t/t2/"; echo evil > "$t/t2/cvecatcher-feeds-20261128/osv/npm/extra.json"
expect_fail "load rejects files not listed in SHA256SUMS" "$airgap/load.sh" "$t/t2/cvecatcher-feeds-20261128" --verify-only
mkdir -p "$t/t3"; cp -R "$b" "$t/t3/"; rm "$t/t3/cvecatcher-feeds-20261128/epss/epss_scores-current.csv.gz"
expect_fail "load rejects a missing file" "$airgap/load.sh" "$t/t3/cvecatcher-feeds-20261128" --verify-only
cp "$b.tar" "$t/bad.tar"; cp "$b.tar.sha256" "$t/bad.tar.sha256"; printf 'x' >> "$t/bad.tar"
expect_fail "load rejects an archive whose sha256 does not match" "$airgap/load.sh" "$t/bad.tar" --verify-only
mkdir -p "$t/t4/cvecatcher-feeds-20261128"; cp -R "$b/." "$t/t4/cvecatcher-feeds-20261128/"
jq '.format = "other/v9"' "$b/manifest.json" > "$t/t4/cvecatcher-feeds-20261128/manifest.json"
expect_fail "load rejects an unknown bundle format" "$airgap/load.sh" "$t/t4/cvecatcher-feeds-20261128" --verify-only
python3 -I - "$t/evil.tar" <<'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w") as t:
    data = b"pwned"
    info = tarfile.TarInfo("cvecatcher-feeds-20261128/../../escape.txt"); info.size = len(data)
    t.addfile(info, io.BytesIO(data))
PY
expect_fail "load rejects path traversal in the archive" "$airgap/load.sh" "$t/evil.tar" --verify-only
[[ ! -e "$t/escape.txt" ]] || fail "traversal wrote outside"
expect_fail "load needs exactly one target" "$airgap/load.sh" "$b.tar" --verify-only --dest "$t/x"

printf '\nairgap tests OK (%d checks)\n' "$pass"
