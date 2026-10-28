#!/bin/sh
set -eu

# Cold-install or repair the Git-owned O3 deployment runner. This script does
# not start, stop, or replace the running controller; the first sync performs
# the normal validated blue/green deployment.
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

deploy_home=${O3_GIT_DEPLOY_HOME:-/opt/o3-deploy}
runtime_root=${O3_DEPLOY_ROOT:-/opt/o3-controller}
remote=${O3_GIT_REMOTE:-git@github.com:mehrnet/control-api.git}
branch=${O3_GIT_BRANCH:-production}
ssh_key=${O3_GIT_SSH_KEY:-/root/.ssh/o3-controller-deploy}
env_file=/etc/o3-git-deploy.env

for command_name in git python3 systemctl systemd-analyze docker caddy ssh; do
  command -v "$command_name" >/dev/null 2>&1 || {
    echo "required command is missing: $command_name" >&2
    exit 2
  }
done
[ -r "$ssh_key" ] || { echo "deployment SSH key is unreadable: $ssh_key" >&2; exit 2; }
[ -d "$runtime_root" ] || { echo "O3 runtime root is missing: $runtime_root" >&2; exit 2; }

install -d -m 0700 "$deploy_home"
repo="$deploy_home/repository"
git_env="ssh -i $ssh_key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes"
if [ -d "$repo/.git" ]; then
  configured=$(git -C "$repo" remote get-url origin)
  [ "$configured" = "$remote" ] || {
    echo "repository origin mismatch: $configured" >&2
    exit 3
  }
else
  [ ! -e "$repo" ] || [ -z "$(find "$repo" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ] || {
    echo "$repo exists and is not an empty Git checkout" >&2
    exit 3
  }
  GIT_SSH_COMMAND="$git_env" git clone --no-checkout --filter=blob:none "$remote" "$repo"
fi
GIT_SSH_COMMAND="$git_env" git -C "$repo" fetch --prune --no-tags origin \
  "+refs/heads/$branch:refs/remotes/origin/$branch"
revision=$(git -C "$repo" rev-parse "origin/$branch")
case "$revision" in
  *[!0-9a-f]*|'') echo "remote returned an invalid revision" >&2; exit 3;;
esac
[ "${#revision}" -eq 40 ] || { echo "remote returned a short revision" >&2; exit 3; }

release="$deploy_home/releases/$revision"
if [ ! -d "$release" ]; then
  install -d -m 0755 "$deploy_home/releases"
  GIT_SSH_COMMAND="$git_env" git -C "$repo" worktree add --detach "$release" "$revision"
fi
runner="$release/ops/scripts/deploy_o3_from_git.py"
[ -r "$runner" ] || { echo "release has no deployment runner" >&2; exit 4; }
python3 -m py_compile "$runner"

# Validate every Git-owned unit before installing anything under /etc. Keep
# this list aligned with MANAGED_UNITS in deploy_o3_from_git.py so a cold
# install and a normal self-update converge to the same host configuration.
managed_units="
host-storage-cleanup.service
host-storage-cleanup.timer
o3-controller-backup.service
o3-controller-backup.timer
o3-database-recovery-drill.service
o3-database-recovery-drill.timer
o3-git-deploy.service
o3-git-deploy.timer
o3-failure-drill.service
o3-failure-drill.timer
o3-storage-maintenance.service
o3-storage-maintenance.timer
"
unit_paths=""
for unit in $managed_units; do
  [ -r "$release/ops/deploy/$unit" ] || { echo "missing deployment unit: $unit" >&2; exit 4; }
  unit_paths="$unit_paths $release/ops/deploy/$unit"
done
# shellcheck disable=SC2086
systemd-analyze verify $unit_paths

tmp_link="$deploy_home/.current.$$"
ln -s "$release" "$tmp_link"
mv -Tf "$tmp_link" "$deploy_home/current"

if [ ! -e "$env_file" ]; then
  install -m 0600 "$release/ops/deploy/o3-git-deploy.env.example" "$env_file"
fi
for unit in $managed_units; do
  install -m 0644 "$release/ops/deploy/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload

# Confirm that the runner can read the selected revision before scheduling it.
O3_GIT_DEPLOY_HOME="$deploy_home" O3_DEPLOY_ROOT="$runtime_root" \
O3_GIT_REMOTE="$remote" O3_GIT_BRANCH="$branch" O3_GIT_SSH_KEY="$ssh_key" \
  python3 "$runner" status >/dev/null
systemctl enable --now \
  host-storage-cleanup.timer o3-controller-backup.timer o3-database-recovery-drill.timer o3-git-deploy.timer \
  o3-failure-drill.timer o3-storage-maintenance.timer

echo "O3 Git deployment runner installed: revision=$revision timer=enabled"
