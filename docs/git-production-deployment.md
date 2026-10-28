# Git-owned production deployments

Production deploys from the private `mehrnet/control-api` repository. The
host, rather than a developer workstation or GitHub Actions runner, performs
the build, tests, health checks, Caddy promotion, and rollback.

## Release flow

1. Push one or more reviewed commits to `main`. One Git push creates one CI
   run, regardless of how many commits are included in that push.
2. After both test jobs pass, GitHub Actions fast-forwards `production` to
   that exact tested commit. It does not build production artifacts or log in
   to the controller host.
3. `o3-git-deploy.timer` fetches the private GitHub `production` branch within
   about one minute using the host's restricted `MehrWizard` SSH identity.
4. The host checks the commit out into an immutable worktree under
   `/opt/o3-deploy/releases/<full-sha>`.
5. Docker independently rebuilds the `test` target and runs the complete
   committed test suite on production.
6. If the O3 agent source tree changed, the host cross-compiles amd64 and
   arm64 exactly once and caches them by source hash. Controller-only releases
   reuse the previous immutable agent release.
7. The existing blue/green deployer validates production, builds the inactive
   web slot, performs direct smoke tests, atomically reloads Caddy, and then
   promotes the worker.
8. The worker durably queues an authenticated update webhook for every active
   agent. Current agents safely self-update; legacy agents bootstrap once via
   Bedrock. Heartbeats also carry the desired release, so missed webhooks and
   temporarily offline nodes converge without SSH.
9. The prior web slot and image stay warm for rollback. The three newest
   release worktrees are retained.

The mutable database, configuration, environment file, and deployment state
remain under `/opt/o3-controller`; no Git operation can overwrite them.

## Failure behavior

- Fetch failure: the current revision remains active.
- Test or image-build failure: no production container or Caddy file changes.
- Candidate health failure: the inactive slot may remain failed, but the active
  slot is unchanged.
- Caddy validation/reload failure: the prior fragment is restored and reloaded.
- Worker promotion failure: Caddy returns to the previous web slot and the old
  worker image is restored.
- A failed SHA is quarantined and is not attempted each minute. Push a new
  commit or run a deliberate `sync --retry-failed` after correcting an
  environmental issue.
- Concurrent timer/manual deploys are rejected by host-level locks.

## Initial host setup

Grant the production host's dedicated read-only SSH identity access to the
private `mehrnet/control-api` repository through `MehrWizard`. Install
Install the service/timer from `ops/deploy/`, copy
`ops/deploy/o3-git-deploy.env.example` to
`/etc/o3-git-deploy.env`, set the remote to
`git@github.com:mehrnet/control-api.git`, and enable the timer:

```bash
systemctl daemon-reload
systemctl enable --now o3-git-deploy.timer
```

Useful operator commands:

```bash
systemctl start o3-git-deploy.service
journalctl -u o3-git-deploy.service -n 200 --no-pager
python3 /opt/o3-deploy/current/ops/scripts/deploy_o3_from_git.py status
python3 /opt/o3-deploy/current/ops/scripts/deploy_o3_blue_green.py status
python3 /opt/o3-deploy/current/ops/scripts/deploy_o3_blue_green.py rollback
```

The `production` branch should disallow force pushes. The server-side test gate
remains mandatory even when GitHub checks have passed. GitHub Actions can only
publish a Git revision; it cannot bypass the host's tests, health gates, Caddy
validation, deployment locks, or automatic rollback.

## Repository-layout migration

Releases before `c2f585a` execute
`scripts/deploy_o3_from_git.py`. The canonical runner now lives at
`ops/scripts/deploy_o3_from_git.py`, but an old runner cannot discover that
path until it has already entered the new release.

The temporary `scripts/deploy_o3_from_git.py` bridge solves that bootstrap
cycle. An old runner discovers the bridge, preserves the authenticated handoff
environment and parent PID, and the bridge executes the canonical runner in
the same process. During promotion, the canonical runner installs the updated
systemd unit whose `ExecStart` points directly at `ops/scripts/`.

After migration, verify the host before removing the bridge:

```bash
readlink -f /opt/o3-deploy/current
systemctl cat o3-git-deploy.service | grep /ops/scripts/deploy_o3_from_git.py
python3 /opt/o3-deploy/current/ops/scripts/deploy_o3_from_git.py status
```

Keep the bridge until every deployment host passes those checks. The canonical
runner deliberately recognizes both layouts so rollback to a pre-migration
release hands execution back to that release's legacy runner.
