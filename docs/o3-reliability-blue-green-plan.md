# O³ reliability and zero-downtime deployment plan

## Invariants

- Keep schema changes additive and readable by the previous release.
- Run two HTTP-only slots but exactly one background worker leader.
- Never let web replicas recover jobs, poll agents, reconcile infrastructure, issue certificates, or perform maintenance.
- Caddy permanently owns HTTPS and public HTTP port 30000 after the one-time bootstrap.
- Promote only a ready candidate; retain the previous slot and image for rollback.
- Never run an online full `VACUUM` or restart customer data-plane containers during controller deployment.

## 1. Runtime and health

- Add explicit `web`, `worker`, and development-compatible `all` process roles.
- Move interrupted-job recovery and background-thread startup out of application construction and into worker-leader startup.
- Enforce singleton work with an exclusive lock in the shared data directory. Persist leader/build/slot heartbeat metadata for diagnostics.
- Add `/livez`, `/readyz`, and `/leaderz`. Make `/healthz` return HTTP 503 whenever its body reports `ready: false`.
- Track startup, draining state, process role/build, local thread liveness, and cadence-specific worker freshness.
- Persist compact current-zone snapshots so both web slots serve identical telemetry without owning worker-local caches.

## 2. Complete the seven reliability fixes

1. Expose real intervals and byte/packet rates in raw and five-minute traffic points.
2. Repair legacy NULL intervals incrementally and use `coalesce` in rollup updates.
3. Mark live samples stale from both observation interval and sample age.
4. Provide one server-derived telemetry coverage contract for fresh, delayed, stale, missing, and metering-capable zones; remove hard-coded UI timing.
5. Quarantine physically impossible meter jumps before totals are updated, while advancing the baseline and recording a bounded audit event.
6. Handle access-upload disconnects quietly without acknowledging or mutating cursors; batch retention deletes and maintain both SQLite databases with measured WAL checkpoints.
7. Detect dead, hung, missing, or stale workers and surface actual readiness status codes and UI warnings.

## 3. Steady-state deployment

- `o3-web-blue`: `127.0.0.1:30001`, no workers.
- `o3-web-green`: `127.0.0.1:30002`, no workers.
- Blue/green worker containers use private loopback health ports and the shared leader lock; only the lock holder performs work.
- All services use immutable image tags, the shared data volume, explicit roles, `/readyz` or `/livez` health checks, and graceful stop budgets.
- Caddy proxies both `o3.w4r.app` and public `:30000` to the active loopback web slot.
- Slot changes render and validate a candidate Caddy fragment, atomically replace it, and reload Caddy. Caddy itself is never restarted.

## 4. Deployment command

Add a locked deployment tool with `status`, `deploy`, `rollback`, `bootstrap`, and `--dry-run`:

1. Verify database quick-check, backup, disk headroom, active slot, worker ownership, and current Caddy state.
2. Build/tag the candidate without touching active services.
3. Start the inactive web and standby worker; require web readiness and prove the worker cannot duplicate leadership.
4. Smoke-test static assets, authentication, read APIs, database access, and build identity directly on loopback.
5. Validate and atomically reload Caddy to the candidate; immediately restore the previous fragment on failure.
6. Drain the old worker, promote the candidate worker, and verify thread freshness and queue progress.
7. Keep the old web warm for fast rollback and record the active slot only after all checks pass.

Rollback switches Caddy to the prior ready web first, then hands worker leadership back. It never restores an old database snapshot automatically.

## 5. One-time production bootstrap

The current monolith owns public port 30000, so bootstrap requires a temporary, narrowly scoped nftables redirect for new non-loopback TCP/30000 connections while existing connections drain. Start and verify the blue web slot first, redirect new direct traffic, switch the HTTPS upstream, gracefully stop the monolith, let Caddy acquire permanent port 30000, remove the temporary rule, then start the singleton worker. Normal deployments never modify nftables.

## 6. Verification gates

- Add focused tests for intervals/rates, age staleness, coverage, anomaly quarantine, disconnects, bounded pruning/WAL maintenance, runtime roles, readiness, worker locking, and deployment contracts.
- Run the full Python and Go test suites.
- Rehearse bootstrap, blue-to-green deployment, rollback, worker death/takeover, slow requests across Caddy reload, direct port 30000 traffic, and every deployment failure point against a copied production-shaped WAL database.
- Canary production for at least two telemetry intervals while watching access-upload retries, worker freshness, queue age, SQLite contention, anomaly counts, and WAL growth before retiring the previous slot.

