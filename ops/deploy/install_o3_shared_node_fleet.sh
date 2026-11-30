#!/usr/bin/env bash
set -euo pipefail
umask 077

container="${O3_SHARED_NODE_SOURCE_CONTAINER:-o3-web-green}"
mode="${1:---install-only}"
case "$mode" in
  --install-only|--enable) ;;
  *) echo "usage: $0 [--install-only|--enable]" >&2; exit 2 ;;
esac

docker inspect "$container" >/dev/null
revision="$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$container")"
[[ "$revision" =~ ^[a-f0-9]{40}$ ]] || {
  echo "controller container does not expose an immutable source revision" >&2
  exit 1
}

root=/opt/o3-controller/shared-node-fleet
release="$root/releases/$revision"
install -d -m 0700 "$release" "$root/releases"
if [[ ! -f "$release/controller_meter.py" ]]; then
  staging="$(mktemp -d "$root/.install.XXXXXX")"
  trap 'rm -rf "$staging"' EXIT
  mkdir -p "$staging/ops-deploy"
  docker cp "$container:/app/source/legacy/o3-agent/shared-node/." "$staging/"
  docker cp "$container:/app/source/ops/deploy/." "$staging/ops-deploy/"
  for source in "$staging"/*.py; do
    [[ -f "$source" ]] && install -m 0644 "$source" "$release/"
  done
  install -m 0755 "$staging/run_bridge.sh" "$release/run_bridge.sh"
  for unit in o3-shared-node-fleet-{bridge,poll,settle,publish}.{service,timer}; do
    install -m 0644 "$staging/ops-deploy/$unit" "/etc/systemd/system/$unit"
  done
  rm -rf "$staging"
  trap - EXIT
fi

ln -sfn "$release" "$root/current.next"
mv -Tf "$root/current.next" "$root/current"
install -d -m 0700 /var/lib/o3-shared-node-fleet
systemctl daemon-reload

if [[ "$mode" == "--enable" ]]; then
  test -s /opt/o3-controller/data/shared-node-fleet/node-targets.json
  test -s /opt/o3-controller/data/shared-node-fleet/panels.json
  systemctl enable --now \
    o3-shared-node-fleet-bridge.timer \
    o3-shared-node-fleet-poll.timer \
    o3-shared-node-fleet-settle.timer \
    o3-shared-node-fleet-publish.timer
fi

printf 'Installed shared-node controller source %s (%s)\n' "$revision" "$mode"
