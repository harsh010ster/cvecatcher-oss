#!/usr/bin/env bash
# cvecatcher air-gap mirror: download every public feed into a dated, checksummed bundle
# that load.sh imports on the offline side. Run on a machine WITH internet access.
#
#   deploy/airgap/mirror.sh [options]
#
# Options:
#   --out DIR              where to write the bundle (default: ./airgap-out)
#   --date YYYYMMDD        bundle date (default: today, UTC)
#   --ecosystems LIST      OSV ecosystems, or "all". Comma separated (needed for names with
#                          spaces, e.g. "npm,Red Hat"); without a comma, space separated.
#                          (default: npm PyPI Maven Go crates.io NuGet RubyGems Packagist Debian Alpine Ubuntu)
#   --skip LIST            comma separated sources to skip: osv,nvd,kev,epss,govulndb
#   --nvd-api-key-file F   file holding an NVD API key (or set NVD_API_KEY). Strongly recommended:
#                          without a key NVD allows 5 requests / 30 s and a full download takes ~15 min.
#   --images TAG           also save the four cvecatcher images at TAG (needs skopeo)
#   --image-registry R     source registry for --images (default: ghcr.io/harsh010ster)
#   --with-chart           also package the Helm chart with its dependencies (needs helm)
#   --no-tar               leave the bundle as a directory (default: also write <bundle>.tar)
#
# Output (bundle format cvecatcher-feeds/v1, see README.md):
#   <out>/cvecatcher-feeds-<date>/
#     osv/<Ecosystem>/all.zip      osv/ecosystems.txt
#     nvd/cves-<startIndex>.json.gz (NVD CVE API 2.0 pages)
#     kev/known_exploited_vulnerabilities.json
#     epss/epss_scores-current.csv.gz
#     govulndb/vulndb.zip
#     [images/<component>.oci.tar] [chart/cvecatcher-<v>.tgz]
#     manifest.json                SHA256SUMS
#   <out>/cvecatcher-feeds-<date>.tar  and  .tar.sha256
#
# Requires: bash 4+, curl, jq, gzip, tar, sha256sum (or shasum). Never logs the NVD API key.
set -euo pipefail

# Endpoints (overridable, e.g. to go through an internal proxy or for tests).
OSV_BASE_URL="${OSV_BASE_URL:-https://osv-vulnerabilities.storage.googleapis.com}"
NVD_API_URL="${NVD_API_URL:-https://services.nvd.nist.gov/rest/json/cves/2.0}"
KEV_URL="${KEV_URL:-https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json}"
EPSS_URL="${EPSS_URL:-https://epss.empiricalsecurity.com/epss_scores-current.csv.gz}"
GOVULNDB_URL="${GOVULNDB_URL:-https://vuln.go.dev/vulndb.zip}"
NVD_PAGE_SIZE="${NVD_PAGE_SIZE:-2000}"   # API maximum
NVD_SLEEP="${NVD_SLEEP:-}"               # seconds between NVD requests; default depends on key
NVD_RETRY_BASE="${NVD_RETRY_BASE:-10}"   # linear backoff base (seconds) for failed NVD pages

FORMAT="cvecatcher-feeds/v1"
DEFAULT_ECOSYSTEMS="npm PyPI Maven Go crates.io NuGet RubyGems Packagist Debian Alpine Ubuntu"

out="./airgap-out"
date_tag="$(date -u +%Y%m%d)"
ecosystems="$DEFAULT_ECOSYSTEMS"
skip=""
nvd_key_file=""
images_tag=""
image_registry="ghcr.io/harsh010ster"
with_chart=false
make_tar=true

log() { printf '%s mirror: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
need() { command -v "$1" >/dev/null || die "missing required tool: $1"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    --date) date_tag="$2"; shift 2 ;;
    --ecosystems) ecosystems="$2"; shift 2 ;;
    --skip) skip=",$2,"; shift 2 ;;
    --nvd-api-key-file) nvd_key_file="$2"; shift 2 ;;
    --images) images_tag="$2"; shift 2 ;;
    --image-registry) image_registry="$2"; shift 2 ;;
    --with-chart) with_chart=true; shift ;;
    --no-tar) make_tar=false; shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

[[ "$date_tag" =~ ^[0-9]{8}$ ]] || die "--date must be YYYYMMDD"
for t in curl jq gzip tar; do need "$t"; done
if command -v sha256sum >/dev/null; then SHA256=(sha256sum); else need shasum; SHA256=(shasum -a 256); fi
skipped() { [[ "$skip" == *",$1,"* ]]; }

nvd_key="${NVD_API_KEY:-}"
if [[ -n "$nvd_key_file" ]]; then
  [[ -r "$nvd_key_file" ]] || die "cannot read --nvd-api-key-file"
  nvd_key="$(tr -d '[:space:]' < "$nvd_key_file")"
fi
if [[ -z "$NVD_SLEEP" ]]; then
  if [[ -n "$nvd_key" ]]; then NVD_SLEEP=1; else NVD_SLEEP=6; fi
fi

bundle_id="cvecatcher-feeds-${date_tag}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
bundle="$out/$bundle_id"
[[ -e "$bundle" ]] && die "$bundle already exists; remove it or pick another --date"
staging="$out/.${bundle_id}.partial"
rm -rf "$staging"
mkdir -p "$staging"
trap 'rm -rf "$staging"' EXIT

# fetch URL DEST: resumable-safe download with retries; fails on HTTP errors.
fetch() {
  local url="$1" dest="$2"
  mkdir -p "$(dirname "$dest")"
  curl -fsSL --retry 6 --retry-delay 5 --retry-connrefused --connect-timeout 30 \
       -A "cvecatcher-airgap-mirror" -o "$dest.part" "$url"
  mv "$dest.part" "$dest"
}

sources_json="[]"
add_source() { # name url path count
  sources_json="$(jq -c --arg n "$1" --arg u "$2" --arg p "$3" --argjson c "$4" \
    '. + [{name: $n, url: $u, path: $p, records: $c}]' <<<"$sources_json")"
}

# ------------------------------------------------------------------ OSV (per ecosystem all.zip)
if ! skipped osv; then
  fetch "$OSV_BASE_URL/ecosystems.txt" "$staging/osv/ecosystems.txt"
  if [[ "$ecosystems" == "all" ]]; then
    mapfile -t eco_list < <(grep -v '^[[:space:]]*$' "$staging/osv/ecosystems.txt")
  elif [[ "$ecosystems" == *,* ]]; then
    IFS=, read -r -a eco_list <<<"$ecosystems"
    for i in "${!eco_list[@]}"; do # trim
      e="${eco_list[i]}"; e="${e#"${e%%[![:space:]]*}"}"; eco_list[i]="${e%"${e##*[![:space:]]}"}"
    done
  else
    read -r -a eco_list <<<"$ecosystems"
  fi
  for eco in "${eco_list[@]}"; do
    grep -qxF "$eco" "$staging/osv/ecosystems.txt" || die "unknown OSV ecosystem: $eco (see osv/ecosystems.txt)"
    enc="$(jq -rn --arg e "$eco" '$e | @uri')"
    log "osv: $eco"
    fetch "$OSV_BASE_URL/$enc/all.zip" "$staging/osv/$eco/all.zip"
    if command -v unzip >/dev/null; then
      unzip -tq "$staging/osv/$eco/all.zip" >/dev/null || die "osv: $eco/all.zip is corrupt"
      n="$(unzip -Z1 "$staging/osv/$eco/all.zip" | grep -c '\.json$' || true)"
    else
      n=-1
    fi
    add_source "osv:$eco" "$OSV_BASE_URL/$enc/all.zip" "osv/$eco/all.zip" "$n"
  done
fi

# ------------------------------------------------------------------ NVD (CVE API 2.0, paginated)
if ! skipped nvd; then
  [[ -n "$nvd_key" ]] || log "nvd: no API key; using the public rate limit (sleep ${NVD_SLEEP}s per page)"
  start=0; total=-1; got=0
  mkdir -p "$staging/nvd"
  while :; do
    page="$(printf '%s/nvd/cves-%07d.json' "$staging" "$start")"
    url="${NVD_API_URL}?resultsPerPage=${NVD_PAGE_SIZE}&startIndex=${start}"
    attempt=0
    while :; do
      attempt=$((attempt + 1))
      # The key goes in a curl config read from stdin, so it never appears in argv or logs.
      if { [[ -n "$nvd_key" ]] && printf 'header = "apiKey: %s"\n' "$nvd_key"; true; } \
         | curl -fsSL --connect-timeout 30 -A "cvecatcher-airgap-mirror" -K - -o "$page" "$url" \
         && jq -e '.totalResults and (.vulnerabilities | type == "array")' "$page" >/dev/null 2>&1; then
        break
      fi
      [[ $attempt -ge 8 ]] && die "nvd: page startIndex=$start failed after $attempt attempts"
      log "nvd: page startIndex=$start failed (attempt $attempt), backing off"
      sleep $((attempt * NVD_RETRY_BASE))
    done
    page_total="$(jq -r '.totalResults' "$page")"
    n="$(jq -r '.vulnerabilities | length' "$page")"
    [[ $total -lt 0 ]] && total="$page_total"
    got=$((got + n))
    gzip -n -9 "$page"
    log "nvd: $got / $total"
    start=$((start + NVD_PAGE_SIZE))
    [[ $start -ge $total || $n -eq 0 ]] && break
    sleep "$NVD_SLEEP"
  done
  # Records can shift between pages while paging; a small drift is normal, a big one is not.
  [[ $got -ge $(( total - total / 100 )) ]] || die "nvd: got $got records, expected ~$total"
  add_source "nvd" "$NVD_API_URL" "nvd/" "$got"
fi

# ------------------------------------------------------------------ CISA KEV
if ! skipped kev; then
  log "kev"
  fetch "$KEV_URL" "$staging/kev/known_exploited_vulnerabilities.json"
  n="$(jq -e '.vulnerabilities | length' "$staging/kev/known_exploited_vulnerabilities.json")" || die "kev: unexpected format"
  add_source "kev" "$KEV_URL" "kev/known_exploited_vulnerabilities.json" "$n"
fi

# ------------------------------------------------------------------ FIRST EPSS
if ! skipped epss; then
  log "epss"
  fetch "$EPSS_URL" "$staging/epss/epss_scores-current.csv.gz"
  gzip -t "$staging/epss/epss_scores-current.csv.gz" || die "epss: corrupt gzip"
  n="$(gzip -dc "$staging/epss/epss_scores-current.csv.gz" | grep -c '^CVE-' || true)"
  [[ $n -gt 0 ]] || die "epss: no CVE rows"
  add_source "epss" "$EPSS_URL" "epss/epss_scores-current.csv.gz" "$n"
fi

# ------------------------------------------------------------------ Go vulnerability DB (govulncheck -db)
if ! skipped govulndb; then
  log "govulndb"
  fetch "$GOVULNDB_URL" "$staging/govulndb/vulndb.zip"
  add_source "govulndb" "$GOVULNDB_URL" "govulndb/vulndb.zip" -1
fi

# ------------------------------------------------------------------ optional: images and chart
if [[ -n "$images_tag" ]]; then
  need skopeo
  for c in worker api webhook-bridge web; do
    log "image: cvecatcher-$c:$images_tag"
    mkdir -p "$staging/images"
    skopeo copy --all --retry-times 3 \
      "docker://$image_registry/cvecatcher-$c:$images_tag" \
      "oci-archive:$staging/images/$c.oci.tar:cvecatcher-$c:$images_tag"
  done
fi
if $with_chart; then
  need helm
  chart_src="$(cd "$(dirname "${BASH_SOURCE[0]}")/../helm/cvecatcher" && pwd)"
  log "chart: packaging $chart_src with dependencies"
  mkdir -p "$staging/chart"
  helm dependency build "$chart_src" >/dev/null
  helm package "$chart_src" --destination "$staging/chart" >/dev/null
  cp "$chart_src/values-airgap.yaml" "$staging/chart/"
fi

# ------------------------------------------------------------------ manifest + checksums
jq -n --arg format "$FORMAT" --arg id "$bundle_id" --arg date "$date_tag" \
      --arg created "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg images "$images_tag" \
      --argjson sources "$sources_json" \
  '{format: $format, bundleId: $id, bundleDate: $date, createdAt: $created,
    images: (if $images == "" then null else $images end), sources: $sources}' \
  > "$staging/manifest.json"

(
  cd "$staging"
  find . -type f ! -name SHA256SUMS -print | sed 's#^\./##' | LC_ALL=C sort \
    | while IFS= read -r f; do "${SHA256[@]}" "$f"; done > SHA256SUMS
)

mv "$staging" "$bundle"
trap - EXIT
log "bundle ready: $bundle ($(wc -l < "$bundle/SHA256SUMS") files)"

if $make_tar; then
  tar_opts=()
  if tar --version 2>/dev/null | grep -q 'GNU tar'; then
    # Reproducible archive: stable order, owner and mtime.
    tar_opts=(--sort=name --owner=0 --group=0 --numeric-owner --mtime="${date_tag:0:4}-${date_tag:4:2}-${date_tag:6:2} 00:00Z")
  fi
  tar -C "$out" "${tar_opts[@]}" -cf "$out/$bundle_id.tar" "$bundle_id"
  (cd "$out" && "${SHA256[@]}" "$bundle_id.tar" > "$bundle_id.tar.sha256")
  log "archive: $out/$bundle_id.tar (sha256 in $bundle_id.tar.sha256)"
fi
