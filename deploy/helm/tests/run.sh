#!/usr/bin/env bash
# CI-like tests for deploy/helm/cvecatcher: helm lint, helm template, policy assertions.
#
#   deploy/helm/tests/run.sh            # fetch bundled deps if missing (needs network once)
#   deploy/helm/tests/run.sh --offline  # never touch the network; skip the bundled-deps scenario
#
# Requires: helm >= 3.14, python3 + PyYAML. Optional: kubeconform (schema-validates manifests).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
chart="$(cd "$here/../cvecatcher" && pwd)"
offline=false
[[ "${1:-}" == "--offline" ]] && offline=true

command -v helm >/dev/null || { echo "helm not found; install helm >= 3.14 (https://helm.sh/docs/intro/install/)" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 not found" >&2; exit 2; }
helm version --short

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

deps_present() {
  # Every dependency in Chart.lock has a tarball in charts/.
  local name version
  while read -r name version; do
    compgen -G "$chart/charts/${name}-${version}.tgz" >/dev/null || return 1
  done < <(awk '/^- name:/{n=$3} /^  version:/{print n, $2}' "$chart/Chart.lock")
}

skip_bundled=()
target="$chart"
if ! deps_present; then
  if ! $offline && helm dependency build "$chart" >/dev/null 2>&1; then
    echo "fetched chart dependencies"
  else
    # Hermetic fallback: test a copy of the chart with the optional dependencies removed.
    echo "dependencies unavailable (offline); testing a copy without bundled Temporal/Postgres"
    cp -R "$chart" "$work/cvecatcher"
    rm -f "$work/cvecatcher/Chart.lock"
    python3 -I - "$work/cvecatcher/Chart.yaml" <<'PY'
import sys, yaml
p = sys.argv[1]
d = yaml.safe_load(open(p))
d.pop("dependencies", None)
open(p, "w").write(yaml.safe_dump(d, sort_keys=False))
PY
    target="$work/cvecatcher"
    skip_bundled=(--skip-bundled)
  fi
fi

python3 -I "$here/test_chart.py" "$target" "${skip_bundled[@]}"

if command -v kubeconform >/dev/null; then
  for f in "" "$chart/values-airgap.yaml" "$here/values/aws-kms.yaml" "$here/values/ingress-digests.yaml"; do
    helm template vc "$target" ${f:+-f "$f"} | kubeconform -strict -summary -kubernetes-version 1.31.0 -
  done
else
  echo "kubeconform not installed; skipping Kubernetes schema validation"
fi
