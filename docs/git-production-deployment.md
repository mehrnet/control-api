# Git-owned production deployments

Production deploys from the private `mehrnet/o3-controller` repository. The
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
5. The host checks the commit out into an immutable worktree under
   `/opt/o3-deploy/releases/<full-sha>`.
6. Docker independently rebuilds the `test` target and runs the complete
   committed test suite on production.
7. The existing blue/green deployer validates production, builds the inactive
   web slot, performs direct smoke tests, atomically reloads Caddy, and then
   promotes the worker.
8. If the O3 agent source tree changed, the host cross-compiles amd64 and
   arm64 exactly once and caches them by source hash. Controller-only releases
   reuse the previous immutable agent release.
9. The worker durably queues an authenticated update webhook for every active
   agent. Current agents safely self-update; legacy agents bootstrap once via
   Bedrock. Heartbeats also carry the desired release, so missed webhooks and
   temporarily offline nodes converge without SSH.
10. The prior web slot and image stay warm for rollback. The three newest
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
private `mehrnet/o3-controller` repository through `MehrWizard`. Install
`scripts/deploy_o3_from_git.py` at
`/opt/o3-git-runner/deploy_o3_from_git.py`, install the service/timer from
`deploy/`, copy `deploy/o3-git-deploy.env.example` to
`/etc/o3-git-deploy.env`, set the remote to
`git@github.com:mehrnet/o3-controller.git`, and enable the timer:

```bash
systemctl daemon-reload
systemctl enable --now o3-git-deploy.timer
```

Useful operator commands:

```bash
systemctl start o3-git-deploy.service
journalctl -u o3-git-deploy.service -n 200 --no-pager
python3 /opt/o3-git-runner/deploy_o3_from_git.py status
python3 /opt/o3-deploy/current/scripts/deploy_o3_blue_green.py status
python3 /opt/o3-deploy/current/scripts/deploy_o3_blue_green.py rollback
```

The `production` branch should disallow force pushes. The server-side test gate
remains mandatory even when GitHub checks have passed. GitHub Actions can only
publish a Git revision; it cannot bypass the host's tests, health gates, Caddy
validation, deployment locks, or automatic rollback.
