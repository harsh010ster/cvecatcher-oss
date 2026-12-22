#!/usr/bin/env bash
# cvecatcher air-gap loader: verify a bundle made by mirror.sh and import it on the offline side.
#
#   deploy/airgap/load.sh BUNDLE [target] [options]
#
# BUNDLE is cvecatcher-feeds-<date>.tar (verified against .tar.sha256 when present next to it)
# or an extracted cvecatcher-feeds-<date>/ directory.
#
# Targets (pick one):
#   --dest DIR             install into a local directory / mounted volume (Docker Compose, NFS)
#   --pvc NAME             install into a Kubernetes PVC via a short-lived loader pod
#     --namespace NS       namespace of the PVC (default: current kubectl context namespace)
#     --loader-image IMG   image with sh + tar (default: busybox:1.37; mirror it to your registry)
#   --verify-only          only verify checksums and the manifest
#
# Other options:
#   --push-images REGISTRY push images/*.oci.tar from the bundle to REGISTRY (needs skopeo)
#   --keep N               bundles to keep in the target (default 2, current included)
#
# Layout written to the target (what the worker mounts read-only, VC_FEED_MIRROR_DIR=.../current):
#   bundles/<bundle-id>/{osv,nvd,kev,epss,govulndb,manifest.json,SHA256SUMS}
#   bundles/<bundle-id>/osv-scanner -> osv     (osv-scanner offline DB layout)
#   bundles/<bundle-id>/govulndb/              (vulndb.zip unpacked for govulncheck -db file://...)
#   current -> bundles/<bundle-id>             (switched atomically after a full copy)
#
# The advisory plane picks up the new `current` on its next scheduled feed run (it reads
# VC_FEED_MIRROR_DIR instead of the network when VC_AIRGAP=true).
set -euo pipefail

FORMAT="cvecatcher-feeds/v1"
bundle_in=""
dest=""
pvc=""
namespace=""
loader_image="busybox:1.37"
verify_only=false
push_registry=""
keep=2

log() { printf '%s load: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
need() { command -v "$1" >/dev/null || die "missing required tool: $1"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dest) dest="$2"; shift 2 ;;
    --pvc) pvc="$2"; shift 2 ;;
    --namespace|-n) namespace="$2"; shift 2 ;;
    --loader-image) loader_image="$2"; shift 2 ;;
    --verify-only) verify_only=true; shift ;;
    --push-images) push_registry="$2"; shift 2 ;;
    --keep) keep="$2"; shift 2 ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown option: $1 (see --help)" ;;
    *) [[ -z "$bundle_in" ]] || die "only one bundle at a time"; bundle_in="$1"; shift ;;
  esac
done

[[ -n "$bundle_in" ]] || die "usage: load.sh BUNDLE (--dest DIR | --pvc NAME | --verify-only) (see --help)"
targets=0
[[ -n "$dest" ]] && targets=$((targets + 1))
[[ -n "$pvc" ]] && targets=$((targets + 1))
$verify_only && targets=$((targets + 1))
[[ -n "$push_registry" && $targets -eq 0 ]] && targets=1
[[ $targets -eq 1 ]] || die "pick exactly one of --dest, --pvc, --verify-only"
[[ "$keep" =~ ^[1-9][0-9]*$ ]] || die "--keep must be a positive integer"
need tar; need jq
if command -v sha256sum >/dev/null; then SHA256=(sha256sum); else need shasum; SHA256=(shasum -a 256); fi
sha_of() { "${SHA256[@]}" "$1" | cut -c1-64; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# ------------------------------------------------------------------ unpack
if [[ -d "$bundle_in" ]]; then
  src="$(cd "$bundle_in" && pwd)"
else
  [[ -f "$bundle_in" ]] || die "no such bundle: $bundle_in"
  if [[ -f "$bundle_in.sha256" ]]; then
    want="$(cut -c1-64 < "$bundle_in.sha256")"
    [[ "$(sha_of "$bundle_in")" == "$want" ]] || die "archive checksum mismatch: $bundle_in"
    log "archive checksum OK"
  else
    log "WARNING: no $bundle_in.sha256 next to the archive; relying on the internal SHA256SUMS only"
  fi
  # Refuse absolute paths and parent traversal before extracting anything.
  if tar -tf "$bundle_in" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then die "archive contains unsafe paths"; fi
  tar -C "$work" --no-same-owner -xf "$bundle_in"
  shopt -s nullglob
  dirs=("$work"/cvecatcher-feeds-*/)
  shopt -u nullglob
  [[ ${#dirs[@]} -eq 1 ]] || die "archive must contain exactly one cvecatcher-feeds-* directory"
  src="${dirs[0]%/}"
fi

# ------------------------------------------------------------------ verify
[[ -f "$src/SHA256SUMS" && -f "$src/manifest.json" ]] || die "not a bundle (missing SHA256SUMS or manifest.json): $src"
fmt="$(jq -r '.format // empty' "$src/manifest.json")"
[[ "$fmt" == "$FORMAT" ]] || die "unsupported bundle format '$fmt' (expected $FORMAT)"
bundle_id="$(jq -r '.bundleId' "$src/manifest.json")"
[[ "$bundle_id" =~ ^cvecatcher-feeds-[0-9]{8}$ ]] || die "bad bundleId in manifest: $bundle_id"
[[ "$(basename "$src")" == "$bundle_id" ]] || die "directory name $(basename "$src") does not match bundleId $bundle_id"

listed="$work/listed"; actual="$work/actual"
checked=0
while IFS= read -r line; do
  hash="${line:0:64}"; path="${line:66}"
  [[ "$hash" =~ ^[0-9a-f]{64}$ && -n "$path" ]] || die "malformed SHA256SUMS line: $line"
  [[ "$path" != /* && "$path" != *..* ]] || die "unsafe path in SHA256SUMS: $path"
  [[ -f "$src/$path" ]] || die "missing file: $path"
  [[ "$(sha_of "$src/$path")" == "$hash" ]] || die "checksum mismatch: $path"
  printf '%s\n' "$path" >> "$listed"
  checked=$((checked + 1))
done < "$src/SHA256SUMS"
(cd "$src" && find . -type f ! -name SHA256SUMS -print | sed 's#^\./##' | LC_ALL=C sort) > "$actual"
LC_ALL=C sort -o "$listed" "$listed"
extra="$(LC_ALL=C comm -13 "$listed" "$actual")"
[[ -z "$extra" ]] || die "files not covered by SHA256SUMS: $(tr '\n' ' ' <<<"$extra")"
grep -qx manifest.json "$listed" || die "manifest.json is not covered by SHA256SUMS"
log "verified $checked files of $bundle_id ($(jq -r '[.sources[].name] | join(", ")' "$src/manifest.json"))"

# ------------------------------------------------------------------ images
if [[ -n "$push_registry" ]]; then
  need skopeo
  tag="$(jq -r '.images // empty' "$src/manifest.json")"
  [[ -n "$tag" && -d "$src/images" ]] || die "bundle has no images (mirror.sh --images TAG)"
  for img in "$src"/images/*.oci.tar; do
    c="$(basename "$img" .oci.tar)"
    log "push cvecatcher-$c:$tag -> $push_registry"
    skopeo copy --all "oci-archive:$img:cvecatcher-$c:$tag" "docker://$push_registry/cvecatcher-$c:$tag"
  done
fi

$verify_only && { log "verify-only: done"; exit 0; }
[[ -z "$dest" && -z "$pvc" ]] && exit 0

# ------------------------------------------------------------------ stage the install tree
stage="$work/stage/bundles/$bundle_id"
mkdir -p "$(dirname "$stage")"
cp -R "$src" "$stage"
rm -rf "$stage/images" # images go to a registry, not the feed volume
if [[ -f "$stage/govulndb/vulndb.zip" ]]; then
  if command -v unzip >/dev/null; then
    unzip -q -o "$stage/govulndb/vulndb.zip" -d "$stage/govulndb"
  elif command -v python3 >/dev/null; then
    python3 -I -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$stage/govulndb/vulndb.zip" "$stage/govulndb"
  else
    die "need unzip or python3 to unpack govulndb/vulndb.zip"
  fi
fi
[[ -d "$stage/osv" ]] && ln -s osv "$stage/osv-scanner"
chmod -R a+rX,go-w "$work/stage"

# ------------------------------------------------------------------ install: local directory
if [[ -n "$dest" ]]; then
  mkdir -p "$dest/bundles"
  dest="$(cd "$dest" && pwd)"
  [[ -e "$dest/bundles/$bundle_id" ]] && die "$dest/bundles/$bundle_id already exists"
  cp -R "$stage" "$dest/bundles/.$bundle_id.partial"
  mv "$dest/bundles/.$bundle_id.partial" "$dest/bundles/$bundle_id"
  ln -sfn "bundles/$bundle_id" "$dest/.current.new"
  mv -fT "$dest/.current.new" "$dest/current" 2>/dev/null || { rm -f "$dest/current"; mv -f "$dest/.current.new" "$dest/current"; }
  # prune: keep the newest $keep bundles (bundle ids sort by date)
  mapfile -t old < <(cd "$dest/bundles" && ls -1d cvecatcher-feeds-* 2>/dev/null | LC_ALL=C sort -r | tail -n +$((keep + 1)))
  for o in "${old[@]}"; do [[ "$o" != "$bundle_id" ]] && rm -rf "${dest:?}/bundles/$o" && log "pruned $o"; done
  log "installed $bundle_id into $dest (current -> bundles/$bundle_id)"
fi

# ------------------------------------------------------------------ install: Kubernetes PVC
if [[ -n "$pvc" ]]; then
  need kubectl
  kc=(kubectl)
  [[ -n "$namespace" ]] && kc+=(--namespace "$namespace")
  pod="cvecatcher-feed-loader-$(date -u +%s)"
  log "starting loader pod $pod for PVC $pvc"
  # Restricted-PSS compliant pod; runs as the same uid/gid as the worker so files are readable.
  "${kc[@]}" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $pod
  labels: { app.kubernetes.io/part-of: cvecatcher, app.kubernetes.io/component: feed-loader }
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    fsGroup: 10001
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: loader
      image: $loader_image
      command: ["sh", "-c", "sleep 3600"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: ["ALL"] }
      resources:
        requests: { cpu: 100m, memory: 64Mi }
        limits: { cpu: "1", memory: 256Mi }
      volumeMounts:
        - { name: feeds, mountPath: /feeds }
  volumes:
    - name: feeds
      persistentVolumeClaim: { claimName: $pvc }
EOF
  cleanup_pod() { "${kc[@]}" delete pod "$pod" --wait=false >/dev/null 2>&1 || true; }
  trap 'cleanup_pod; rm -rf "$work"' EXIT
  "${kc[@]}" wait --for=condition=Ready "pod/$pod" --timeout=300s >/dev/null
  "${kc[@]}" exec "$pod" -- sh -c "test ! -e /feeds/bundles/$bundle_id" || die "bundle $bundle_id already present in PVC $pvc"
  log "copying bundle into PVC"
  tar -C "$work/stage/bundles" -cf - "$bundle_id" \
    | "${kc[@]}" exec -i "$pod" -- sh -c "mkdir -p /feeds/bundles/.incoming && tar -C /feeds/bundles/.incoming -xf - && mv /feeds/bundles/.incoming/$bundle_id /feeds/bundles/$bundle_id && rmdir /feeds/bundles/.incoming"
  "${kc[@]}" exec "$pod" -- sh -c "
    set -e
    cd /feeds
    ln -sfn bundles/$bundle_id current
    ls -1d bundles/cvecatcher-feeds-* | sort -r | tail -n +$((keep + 1)) | while read -r o; do rm -rf \"\$o\"; done
    ls -l /feeds/current"
  log "installed $bundle_id into PVC $pvc (current -> bundles/$bundle_id)"
fi
