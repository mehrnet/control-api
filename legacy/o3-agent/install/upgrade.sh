#!/bin/sh
set -eu

# This is intentionally separate from install.sh. The upgrade shell never
# reloads sysctls or touches packages, nftables, Docker, containers, or the
# persisted data plane. The restarted agent may repair changed proc sysctls.
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
: "${O3_AGENT_URL:?set O3_AGENT_URL}"
: "${O3_AGENT_SHA256:?set O3_AGENT_SHA256}"
: "${O3_EXPECTED_NODE_ID:?set O3_EXPECTED_NODE_ID}"

for command_name in curl flock sed sha256sum systemctl; do
  command -v "$command_name" >/dev/null 2>&1 || {
    echo "required command is missing: $command_name" >&2
    exit 2
  }
done
[ -r /etc/o3-agent.env ] || { echo "/etc/o3-agent.env is missing" >&2; exit 2; }
[ -x /usr/local/bin/o3-agent ] || { echo "installed o3-agent binary is missing" >&2; exit 2; }

install -d -m 0755 /run/lock
exec 9>/run/lock/o3-agent-upgrade.lock
flock -n 9 || { echo "another O3 upgrade is already running" >&2; exit 3; }
maintenance_lock=/var/lib/o3-agent/upgrade.lock
tmp=""
cleanup() {
  rm -f "$maintenance_lock" /usr/local/bin/.o3-agent.new.$$ /usr/local/bin/.o3-agent.rollback.$$
  [ -z "$tmp" ] || rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM
umask 077
: >"$maintenance_lock"

# The file is root-owned and mode 0600. Loading it avoids placing the API token
# in the generated command or process arguments.
set -a
. /etc/o3-agent.env
set +a
: "${O3_API_TOKEN:?O3_API_TOKEN is missing from /etc/o3-agent.env}"
if [ -n "${O3_CONTROLLER_URL:-}" ]; then
  if grep -q '^O3_CONTROLLER_URL=' /etc/o3-agent.env; then
    sed -i "s|^O3_CONTROLLER_URL=.*|O3_CONTROLLER_URL=$O3_CONTROLLER_URL|" /etc/o3-agent.env
  else
    printf '\nO3_CONTROLLER_URL=%s\n' "$O3_CONTROLLER_URL" >>/etc/o3-agent.env
  fi
fi

old_listen=${O3_LISTEN:-0.0.0.0:30000}
listen=${O3_TARGET_LISTEN:-$old_listen}
old_port=${old_listen##*:}
port=${listen##*:}
case "$old_port" in *[!0-9]*|'') echo "unsupported current O3_LISTEN: $old_listen" >&2; exit 2;; esac
case "$port" in *[!0-9]*|'') echo "unsupported O3_LISTEN: $listen" >&2; exit 2;; esac
status_url="http://127.0.0.1:$old_port/v1/status"
auth="Authorization: Bearer $O3_API_TOKEN"

# Keep both O³ control-plane ports outside any administrator-expanded
# ephemeral range. This is harmless on rollback and avoids a bind race after
# reboot on hosts whose ip_local_port_range extends beyond 60999.
reserved=$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null || true)
reserved=$(printf '%s\n' "$reserved,63002,63003" \
  | tr ',' '\n' \
  | awk '/^[0-9]+(-[0-9]+)?$/ { if (!seen[$0]++) print $0 }' \
  | sort -n \
  | paste -sd, -)
printf 'net.ipv4.ip_local_reserved_ports = %s\n' "$reserved" \
  >/etc/sysctl.d/99-o3-reserved-ports.conf
sysctl -q -w "net.ipv4.ip_local_reserved_ports=$reserved"

status() {
  curl --noproxy '*' -fsS --connect-timeout 2 --max-time 10 -H "$auth" "$status_url"
}
string_field() {
  printf '%s' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p"
}
number_field() {
  printf '%s' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p"
}
rollback() {
  echo "upgrade verification failed; restoring previous agent" >&2
  install -m 0755 "$previous" /usr/local/bin/.o3-agent.rollback.$$
  mv -f /usr/local/bin/.o3-agent.rollback.$$ /usr/local/bin/o3-agent
  if grep -q '^O3_LISTEN=' /etc/o3-agent.env; then
    sed -i "s|^O3_LISTEN=.*|O3_LISTEN=$old_listen|" /etc/o3-agent.env
  else
    printf '\nO3_LISTEN=%s\n' "$old_listen" >>/etc/o3-agent.env
  fi
  systemctl restart o3-agent
  exit 1
}

persisted_baseline=false
if before=$(status 2>/dev/null); then
  printf '%s' "$before" | grep -q '"reconciling":true' && {
    echo "agent reconciliation is active; retry the upgrade later" >&2
    exit 4
  }
else
  # Agents before 0.2.2 applied controller CIDR filtering to loopback. Their
  # atomically persisted applied state is a safe one-time upgrade baseline.
  [ -r /var/lib/o3-agent/applied.json ] || {
    echo "current agent is unavailable and has no persisted state; refusing upgrade" >&2
    exit 4
  }
  before=$(cat /var/lib/o3-agent/applied.json)
  persisted_baseline=true
  if [ -r /var/lib/o3-agent/desired.json ]; then
    desired=$(cat /var/lib/o3-agent/desired.json)
    desired_generation=$(number_field "$desired" generation)
    applied_generation=$(number_field "$before" generation)
    [ "$desired_generation" = "$applied_generation" ] || {
      echo "persisted desired/applied generations differ; reconciliation may be active" >&2
      exit 4
    }
  fi
fi
before_node=$(string_field "$before" node_id)
before_instance=$(string_field "$before" instance_id)
before_generation=$(number_field "$before" generation)
before_dropped_events=$(number_field "$before" dropped_events)
if [ "$persisted_baseline" = true ]; then
	[ -r /var/lib/o3-agent/identity.json ] || {
		echo "persisted agent identity is missing; refusing upgrade" >&2
		exit 4
	}
	before_instance=$(string_field "$(cat /var/lib/o3-agent/identity.json)" instance_id)
	before_hash=$(string_field "$before" hash)
  before_routes=$(printf '%s' "$before" | grep -o '"public_port"' | wc -l | tr -d ' ')
else
  before_hash=$(string_field "$before" state_hash)
  before_routes=$(number_field "$before" routes)
fi
[ "$before_node" = "$O3_EXPECTED_NODE_ID" ] || {
  echo "node identity mismatch: expected $O3_EXPECTED_NODE_ID, got $before_node" >&2
  exit 4
}
[ -n "$before_instance" ] && [ -n "$before_generation" ] && [ -n "$before_hash" ] && [ -n "$before_routes" ] || {
  echo "current agent returned an incomplete status" >&2
  exit 4
}

tmp=$(mktemp -d)
candidate="$tmp/o3-agent"
curl -fsSL --retry 3 --connect-timeout 10 "$O3_AGENT_URL" -o "$candidate"
printf '%s  %s\n' "$O3_AGENT_SHA256" "$candidate" | sha256sum -c - >/dev/null
chmod 0755 "$candidate"
# The pinned SHA-256 is the release identity check; do not execute the
# candidate just to query its version before replacing the running agent.

install -d -m 0700 /var/lib/o3-agent/bin
previous=/var/lib/o3-agent/bin/o3-agent.previous
install -m 0755 /usr/local/bin/o3-agent "$previous.new"
mv -f "$previous.new" "$previous"
install -m 0755 "$candidate" /usr/local/bin/.o3-agent.new.$$
mv -f /usr/local/bin/.o3-agent.new.$$ /usr/local/bin/o3-agent

if grep -q '^O3_LISTEN=' /etc/o3-agent.env; then
  sed -i "s|^O3_LISTEN=.*|O3_LISTEN=$listen|" /etc/o3-agent.env
else
  printf '\nO3_LISTEN=%s\n' "$listen" >>/etc/o3-agent.env
fi
status_url="http://127.0.0.1:$port/v1/status"

# Only the userspace controller is restarted. Kernel routes and conntrack are
# deliberately left untouched and continue forwarding throughout this step.
systemctl restart o3-agent || rollback

after=""
attempt=0
while [ "$attempt" -lt 45 ]; do
  if candidate_status=$(status 2>/dev/null); then
    # HTTP becomes available before startup optimization intentionally. Wait
    # for critical forwarding settings instead of rolling back during that
    # short management-only window.
    if printf '%s' "$candidate_status" | grep -q '"network_optimizer_critical_ready":true'; then
      after=$candidate_status
      break
    fi
  fi
  attempt=$((attempt + 1))
  sleep 2
done
[ -n "$after" ] || rollback

after_node=$(string_field "$after" node_id)
after_instance=$(string_field "$after" instance_id)
after_generation=$(number_field "$after" generation)
after_dropped_events=$(number_field "$after" dropped_events)
after_hash=$(string_field "$after" state_hash)
after_routes=$(number_field "$after" routes)
after_version=$(string_field "$after" version)
after_optimizer_state=$(string_field "$after" network_optimizer_state)
after_profile_revision=$(string_field "$after" network_profile_revision)
[ "$after_node" = "$before_node" ] || rollback
[ "$after_instance" = "$before_instance" ] || rollback
[ "$after_generation" = "$before_generation" ] || rollback
[ "$after_hash" = "$before_hash" ] || rollback
[ "$after_routes" = "$before_routes" ] || rollback
[ "$after_version" = "$candidate_version" ] || rollback
[ "${after_dropped_events:-0}" -le "${before_dropped_events:-0}" ] || rollback
[ -n "$after_optimizer_state" ] || rollback
printf '%s' "$after" | grep -q '"network_optimizer_critical_ready":true' || rollback
[ -n "$after_profile_revision" ] || rollback

echo "o3-agent upgraded safely: node=$after_node version=$after_version generation=$after_generation routes=$after_routes network_profile=$after_profile_revision"
