#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then echo "run as root" >&2; exit 1; fi
: "${O3_NODE_ID:?set O3_NODE_ID}"
: "${O3_ROLE:?set O3_ROLE to physical, relay, or auto}"
: "${O3_API_TOKEN:?set O3_API_TOKEN}"

case "$O3_ROLE" in physical|relay|auto) ;; *) echo "invalid O3_ROLE" >&2; exit 2;; esac
arch=$(uname -m)
case "$arch" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo "unsupported architecture: $arch" >&2; exit 2;; esac

if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y ca-certificates curl nftables util-linux kmod unzip
  kernel_extra="linux-modules-extra-$(uname -r)"
  if apt-cache show "$kernel_extra" >/dev/null 2>&1; then
    apt-get install -y "$kernel_extra"
  fi
  if [ "$O3_ROLE" != relay ]; then
    apt-get install -y apparmor
    # Keep an existing Docker installation intact. Ubuntu's docker.io pulls
    # the distro `containerd` package, which conflicts with Docker CE's
    # `containerd.io`; asking apt for docker.io unconditionally breaks hosts
    # which already use the official Docker repository.
    if ! command -v docker >/dev/null 2>&1; then
      docker_ce_candidate=$(apt-cache policy docker-ce 2>/dev/null | awk '/Candidate:/ { print $2; exit }')
      if [ -n "$docker_ce_candidate" ] && [ "$docker_ce_candidate" != "(none)" ]; then
        apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
      else
        # A stale/partial Docker CE container runtime cannot coexist with the
        # Ubuntu runtime required by docker.io. It is safe to replace here
        # because no Docker CLI/runtime is installed yet.
        if dpkg-query -W -f='${Status}' containerd.io 2>/dev/null | grep -q 'install ok installed'; then
          apt-get remove -y containerd.io
        fi
        apt-get install -y docker.io
      fi
    fi
  fi
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y ca-certificates curl nftables util-linux kmod unzip
  if [ "$O3_ROLE" != relay ] && ! command -v docker >/dev/null 2>&1; then
    dnf install -y docker
  fi
else
  echo "install Docker and nftables before running this installer" >&2; exit 3
fi

install -d -m 0700 /var/lib/o3-agent /var/lib/o3
if [ -n "${O3_AGENT_BINARY:-}" ]; then
  install -m 0755 "$O3_AGENT_BINARY" /usr/local/bin/o3-agent
else
  url="${O3_AGENT_URL:-https://control-api.mehrnet.com/agent/o3-agent-linux-$arch}"
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  curl -fL --retry 3 --connect-timeout 10 "$url" -o "$tmp"
  install -m 0755 "$tmp" /usr/local/bin/o3-agent
fi

# Marzban Node's upstream image currently bundles an old Xray build. Reality
# clients using the current TLS stack reset against it, so physical O3 nodes
# carry a checksum-pinned Xray binary and bind it into every Marzban container.
if [ "$O3_ROLE" != relay ]; then
  xray_version=26.3.27
  case "$arch" in
    amd64)
      xray_asset=Xray-linux-64.zip
      xray_sha256=23cd9af937744d97776ee35ecad4972cf4b2109d1e0fe6be9930467608f7c8ae
      ;;
    arm64)
      xray_asset=Xray-linux-arm64-v8a.zip
      xray_sha256=4d30283ae614e3057f730f67cd088a42be6fdf91f8639d82cb69e48cde80413c
      ;;
  esac
  xray_dir=/var/lib/o3/bin
  xray_path="$xray_dir/xray-$xray_version"
  install -d -m 0755 "$xray_dir"
  if ! "$xray_path" version 2>/dev/null | head -n 1 | grep -q "Xray $xray_version"; then
    xray_tmp=$(mktemp -d)
    curl -fL --retry 3 --connect-timeout 10 \
      "https://github.com/XTLS/Xray-core/releases/download/v$xray_version/$xray_asset" \
      -o "$xray_tmp/xray.zip"
    echo "$xray_sha256  $xray_tmp/xray.zip" | sha256sum -c -
    unzip -q "$xray_tmp/xray.zip" xray -d "$xray_tmp"
    install -m 0755 "$xray_tmp/xray" "$xray_path"
    rm -rf "$xray_tmp"
  fi
fi

cat >/etc/o3-agent.env <<EOF
O3_NODE_ID=$O3_NODE_ID
O3_ROLE=$O3_ROLE
O3_API_TOKEN=$O3_API_TOKEN
O3_LISTEN=${O3_LISTEN:-0.0.0.0:63003}
O3_ALLOWED_CIDRS=${O3_ALLOWED_CIDRS:-}
O3_CONTROLLER_URL=${O3_CONTROLLER_URL:-}
O3_STATE_DIR=/var/lib/o3-agent
O3_APPLY=${O3_APPLY:-false}
O3_NETWORK_PROFILE_INTERVAL=${O3_NETWORK_PROFILE_INTERVAL:-5m}
EOF
chmod 0600 /etc/o3-agent.env

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
network_baseline=/var/lib/o3-agent/network-profile.conf
if [ ! -e "$network_baseline" ]; then
  install -m 0600 "$script_dir/99-o3-network.conf" "$network_baseline"
fi
# Keep O³ control-plane sockets out of any locally customized ephemeral range.
# Preserve administrator-defined reservations rather than replacing them.
reserved=$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null || true)
reserved=$(printf '%s\n' "$reserved,63002,63003" \
  | tr ',' '\n' \
  | awk '/^[0-9]+(-[0-9]+)?$/ { if (!seen[$0]++) print $0 }' \
  | sort -n \
  | paste -sd, -)
baseline_tmp="$network_baseline.new"
awk '$1 != "net.ipv4.ip_local_reserved_ports" { print }' "$network_baseline" >"$baseline_tmp"
printf 'net.ipv4.ip_local_reserved_ports = %s\n' "$reserved" >>"$baseline_tmp"
chmod 0600 "$baseline_tmp"
mv -f "$baseline_tmp" "$network_baseline"
ln -sfn "$network_baseline" /etc/sysctl.d/99-o3-network.conf
rm -f /etc/sysctl.d/99-o3-reserved-ports.conf
install -m 0644 "$script_dir/o3-agent.service" /etc/systemd/system/o3-agent.service
install -m 0755 "$script_dir/o3-zram" /usr/local/sbin/o3-zram
install -m 0644 "$script_dir/o3-zram.service" /etc/systemd/system/o3-zram.service
if [ "$O3_ROLE" != relay ]; then
  install -d -m 0755 /etc/systemd/system/docker.service.d
  install -m 0644 "$script_dir/docker-o3.conf" /etc/systemd/system/docker.service.d/o3-ordering.conf
fi
modprobe tcp_bbr 2>/dev/null || true
modprobe nf_conntrack 2>/dev/null || true
# Bootstrap only this conservative profile. The agent subsequently writes
# changed proc sysctls individually and atomically refreshes the boot baseline.
sysctl -q -p "$network_baseline"
systemctl daemon-reload
systemctl enable --now nftables
if ! systemctl enable --now o3-zram.service; then
  echo "warning: zram is unavailable on this kernel; continuing without it" >&2
fi
if [ "$O3_ROLE" != relay ]; then
  systemctl enable --now docker
  # Some distributions start Docker during package installation, before the
  # nftables service is enabled. Loading nftables can then clear Docker's
  # compatibility chains while leaving docker.service reported as active.
  # Restart only when that chain is missing; never bounce a healthy node.
  if ! iptables -w -t nat -S DOCKER >/dev/null 2>&1; then
    systemctl restart docker
  fi
fi
systemctl enable o3-agent
# Bootstrap installs and repairs host dependencies. Routine upgrades use
# upgrade.sh so package managers, nftables and Docker remain untouched; the
# restarted agent only reconciles individual network settings that drifted.
systemctl restart o3-agent
if [ "${O3_APPLY:-false}" = true ]; then
  echo "o3-agent installed and ready for controller reconciliation"
else
  echo "o3-agent installed in planning mode; set O3_APPLY=true only after validating /v1/plan"
fi
