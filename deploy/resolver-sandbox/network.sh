#!/usr/bin/env bash
# Creates (up) or removes (down) the resolver sandbox network and its egress proxy.
#
#   cvc-resolver-sandbox  --internal bridge with inhibit_ipv4: no route out AND no host address on the bridge (a plain
#                         --internal network still lets containers reach host services on the gateway IP, verified
#                         2026-12-02). Sandboxes join it.
#   cvc-resolver-egress   proxy container on BOTH that network and cvc-resolver-uplink (a normal bridge); the only
#                         way out of the sandbox network, allow-listed registries only (src/egress/proxy.ts).
#
# Env: CVC_UPSTREAM_PROXY (development only: chain through an outbound proxy reachable from the uplink bridge,
#      e.g. http://172.19.0.1:3129; the proxy then does no DNS check of its own);
#      CVC_EXTRA_ALLOWED_HOSTS (comma-separated, e.g. a customer's public mirror; prefer none).
set -euo pipefail
cmd="${1:-up}"
NET=cvc-resolver-sandbox
UPLINK=cvc-resolver-uplink
PROXY=cvc-resolver-egress
IMAGE="${CVC_EGRESS_IMAGE:-cvecatcher/resolver-egress:1}"

case "$cmd" in
  up)
    docker network inspect "$NET" >/dev/null 2>&1 || docker network create --internal --driver bridge --ipv6=false \
      --opt com.docker.network.bridge.inhibit_ipv4=true --opt com.docker.network.bridge.enable_icc=true "$NET" >/dev/null
    docker network inspect "$UPLINK" >/dev/null 2>&1 || docker network create --driver bridge "$UPLINK" >/dev/null
    docker rm -f "$PROXY" >/dev/null 2>&1 || true
    docker run -d --name "$PROXY" --restart unless-stopped --network "$UPLINK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges=true --pids-limit 256 --memory 256m \
      -e PORT=3128 -e CVC_UPSTREAM_PROXY="${CVC_UPSTREAM_PROXY:-}" -e CVC_EXTRA_ALLOWED_HOSTS="${CVC_EXTRA_ALLOWED_HOSTS:-}" \
      "$IMAGE" >/dev/null
    docker network connect "$NET" "$PROXY"
    echo "resolver sandbox network $NET up; egress proxy $PROXY:3128"
    ;;
  down)
    docker rm -f "$PROXY" >/dev/null 2>&1 || true
    docker network rm "$NET" "$UPLINK" >/dev/null 2>&1 || true
    ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
