# Git-owned production deployments

Production deploys from the private `mehrnet/o3-controller` repository. The
host, rather than a developer workstation or GitHub Actions runner, performs
the build, tests, health checks, Caddy promotion, and rollback.

## Release flow

1. Merge reviewed work into `main`.
2. Fast-forward the protected `production` branch to the approved commit and
   push it.
3. `o3-git-deploy.timer` fetches `production` with a read-only GitHub deploy
   key within about one minute.
4. The host checks the commit out into an immutable worktree under
   `/opt/o3-deploy/releases/<full-sha>`.
5. Docker builds the `test` target and runs the complete committed test suite.
6. The existing blue/green deployer validates production, builds the inactive
   web slot, performs direct smoke tests, atomically reloads Caddy, and then
   promotes the worker.
7. The prior web slot and image stay warm for rollback. The three newest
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

Create a read-only key and add its public half as a GitHub deploy key for the
private repository:

```bash
ssh-keygen -t ed25519 -N '' -C o3-production \
  -f /root/.ssh/o3-controller-deploy
cat /root/.ssh/o3-controller-deploy.pub
```

Install `scripts/deploy_o3_from_git.py` at
`/opt/o3-git-runner/deploy_o3_from_git.py`, install the service/timer from
`deploy/`, copy `deploy/o3-git-deploy.env.example` to
`/etc/o3-git-deploy.env`, and enable the timer:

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

The `production` branch should disallow force pushes and require the repository
test workflow before merge. The server-side test gate remains mandatory even
when GitHub checks have passed.

