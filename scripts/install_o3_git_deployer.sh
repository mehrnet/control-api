#!/bin/sh
set -eu

# Cold-install or repair the Git-owned O3 deployment runner. This script does
# not start, stop, or replace the running controller; the first sync performs
# the normal validated blue/green deployment.
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

deploy_home=${O3_GIT_DEPLOY_HOME:-/opt/o3-deploy}
runtime_root=${O3_DEPLOY_ROOT:-/opt/o3-controller}
remote=${O3_GIT_REMOTE:-git@github.com:mehrnet/o3-controller.git}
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
runner="$release/scripts/deploy_o3_from_git.py"
[ -r "$runner" ] || { echo "release has no deployment runner" >&2; exit 4; }
python3 -m py_compile "$runner"

# Validate committed unit files before installing anything under /etc.
systemd-analyze verify \
  "$release/deploy/o3-git-deploy.service" \
  "$release/deploy/o3-git-deploy.timer"

tmp_link="$deploy_home/.current.$$"
ln -s "$release" "$tmp_link"
mv -Tf "$tmp_link" "$deploy_home/current"

if [ ! -e "$env_file" ]; then
  install -m 0600 "$release/deploy/o3-git-deploy.env.example" "$env_file"
fi
install -m 0644 "$release/deploy/o3-git-deploy.service" \
  /etc/systemd/system/o3-git-deploy.service
install -m 0644 "$release/deploy/o3-git-deploy.timer" \
  /etc/systemd/system/o3-git-deploy.timer
systemctl daemon-reload

# Confirm that the runner can read the selected revision before scheduling it.
O3_GIT_DEPLOY_HOME="$deploy_home" O3_DEPLOY_ROOT="$runtime_root" \
O3_GIT_REMOTE="$remote" O3_GIT_BRANCH="$branch" O3_GIT_SSH_KEY="$ssh_key" \
  python3 "$runner" status >/dev/null
systemctl enable --now o3-git-deploy.timer

echo "O3 Git deployment runner installed: revision=$revision timer=enabled"
