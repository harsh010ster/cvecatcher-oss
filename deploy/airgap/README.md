# deploy/airgap: offline feeds and fully offline install

Hosting shape A can run with **no internet access at all**. The advisory feeds are mirrored
on a connected machine (`mirror.sh`), carried across the air gap as one checksummed archive,
and imported on the inside (`load.sh`). In air-gapped mode AI is off and the pipeline is
deterministic-only (architecture: *Air-gapped mode*); reachability falls back to the static
analyzers or `NEEDS_HUMAN`.

## Bundle format `cvecatcher-feeds/v1`

```
cvecatcher-feeds-<YYYYMMDD>/
  osv/ecosystems.txt                       OSV's ecosystem list at mirror time
  osv/<Ecosystem>/all.zip                  OSV bulk export per ecosystem (one JSON per advisory)
  nvd/cves-<startIndex:7>.json.gz          NVD CVE API 2.0 pages, verbatim (2000 CVEs per page)
  kev/known_exploited_vulnerabilities.json CISA KEV catalog
  epss/epss_scores-current.csv.gz          FIRST EPSS scores (all CVEs)
  govulndb/vulndb.zip                      Go vulnerability DB (govulncheck -db file://...)
  images/<component>.oci.tar               optional (--images TAG)
  chart/cvecatcher-<v>.tgz                optional (--with-chart), dependencies included
  manifest.json                            format, bundleId, createdAt, sources[{name,url,path,records}]
  SHA256SUMS                               sha256 of every other file, sorted, `sha256sum -c` compatible
cvecatcher-feeds-<YYYYMMDD>.tar           reproducible tar of the directory (GNU tar)
cvecatcher-feeds-<YYYYMMDD>.tar.sha256    checksum to compare across the gap
```

`load.sh` rejects a bundle if any file is missing, modified, **or not listed** in `SHA256SUMS`,
if the archive checksum differs, if the format is unknown, or if the archive contains absolute
or `..` paths.

After `load.sh` the target (a directory or the `cvecatcher-feeds` PVC) looks like:

```
bundles/cvecatcher-feeds-<date>/...       (+ osv-scanner -> osv, govulndb/ unpacked)
current -> bundles/cvecatcher-feeds-<date>
```

The worker mounts it read-only at `/var/lib/cvecatcher/feeds` with
`VC_FEED_MIRROR_DIR=/var/lib/cvecatcher/feeds/current` and
`OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` pointing at the same place, so `osv-scanner
--offline-vulnerabilities` and `govulncheck -db file://$VC_FEED_MIRROR_DIR/govulndb` work offline.
The advisory plane ingests the new `current` on its next scheduled feed run.

## 1. Outside: mirror

Requirements: bash 4+, curl, jq, gzip, tar, sha256sum (or shasum); unzip (optional, integrity
check + counts); skopeo for `--images`; helm for `--with-chart`.

```sh
# Get a free NVD API key (https://nvd.nist.gov/developers/request-an-api-key); never pass it on the command line.
printf '%s' "$KEY" > ~/.nvd-key && chmod 600 ~/.nvd-key

deploy/airgap/mirror.sh --out /media/transfer \
  --nvd-api-key-file ~/.nvd-key \
  --images 0.1.0 --with-chart
# -> /media/transfer/cvecatcher-feeds-20261128.tar (+ .tar.sha256)
```

- `--ecosystems "npm,PyPI,Maven,Go,Red Hat"` or `--ecosystems all` (default: npm PyPI Maven Go
  crates.io NuGet RubyGems Packagist Debian Alpine Ubuntu).
- `--skip nvd,epss` to leave sources out (e.g. a quick KEV-only refresh).
- Without an NVD key the public limit is 5 requests / 30 s: a full NVD download takes ~15 min
  instead of ~3. The key is sent through a curl config on stdin, so it never shows in `ps` or logs.
- All endpoints can be overridden (`OSV_BASE_URL`, `NVD_API_URL`, `KEV_URL`, `EPSS_URL`,
  `GOVULNDB_URL`), e.g. to go through a corporate proxy.
- Refresh cadence: daily or weekly. Each run is a full snapshot; there are no deltas to apply
  in order, so a missed transfer never corrupts anything.

## 2. Across the gap

Carry `cvecatcher-feeds-<date>.tar` and `.tar.sha256`. Compare the checksum out-of-band if
your process requires it (`sha256sum -c cvecatcher-feeds-<date>.tar.sha256`).

## 3. Inside: first offline install

```sh
B=cvecatcher-feeds-20261128.tar
NS=cvecatcher

# 3a. verify, and push images into the internal registry
deploy/airgap/load.sh $B --verify-only
deploy/airgap/load.sh $B --push-images registry.internal.example/cvecatcher

# 3b. namespace, secrets, feed volume
kubectl create ns $NS
kubectl label ns $NS pod-security.kubernetes.io/enforce=restricted
kubectl -n $NS create secret generic cvecatcher-postgres --from-literal=url='postgres://vc_app:...@pg.internal:5432/cvecatcher?sslmode=verify-full'
kubectl -n $NS create secret generic cvecatcher-kms --from-literal=master-key="$(openssl rand -base64 32)"
kubectl -n $NS apply -f - <<'EOF'
apiVersion: v1
kind: PersistentVolumeClaim
metadata: { name: cvecatcher-feeds }
spec:
  accessModes: [ReadWriteOnce]    # ReadWriteMany if worker pods span nodes
  resources: { requests: { storage: 20Gi } }
EOF

# 3c. feeds into the PVC (loader image must be in the internal registry)
deploy/airgap/load.sh $B --pvc cvecatcher-feeds -n $NS --loader-image registry.internal.example/library/busybox:1.37

# 3d. chart (packaged with its dependencies by mirror.sh --with-chart)
tar -xf $B cvecatcher-feeds-20261128/chart
helm install cvecatcher cvecatcher-feeds-20261128/chart/cvecatcher-0.1.0.tgz -n $NS \
  -f cvecatcher-feeds-20261128/chart/values-airgap.yaml \
  --set temporal.address=temporal-frontend.temporal.svc:7233
```

With `airgap.enabled=true` the chart refuses any AI provider other than `disabled`, renders no
internet egress in its NetworkPolicies, and mounts the feed PVC read-only into the worker.
`kms.mode=aws` offline needs a KMS VPC endpoint listed in `networkPolicy.extraEgress`.

Docker Compose instead of Kubernetes: `load.sh $B --dest /srv/cvecatcher/feeds` and bind-mount
that directory read-only at `/var/lib/cvecatcher/feeds` in the worker container.

## 4. Inside: refresh

```sh
deploy/airgap/load.sh cvecatcher-feeds-20261205.tar --pvc cvecatcher-feeds -n cvecatcher --keep 2
```

The new bundle is copied completely before `current` is switched, and the previous one is kept
(`--keep 2`) so a bad bundle can be rolled back by re-pointing `current`.

## What does not work offline

- **Fix (Renovate)** needs package registries. Point Renovate at internal mirrors
  (Artifactory/Nexus) and add them to `networkPolicy.extraEgress`, or leave `fix` unentitled.
- **deps.dev / registry metadata** enrichment is skipped; fix versions come from the advisories.
- **GHSA** is covered through OSV (GHSA advisories are in the OSV export); **vendor CSAF** feeds
  are not mirrored yet.
- **AI** is disabled by design.

## Tests

`deploy/airgap/tests/run.sh` runs both scripts end to end against a fake `curl`
(`fake_curl.py`) and generated fixtures: pagination with a retried failure, manifest and
checksums, API-key hygiene, install/switch/prune, and tamper/traversal rejection.
No network, no cluster. Requires bash 4+, jq, python3.
