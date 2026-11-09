# O3 Xray resilience policy

Operator-authorized production change on November 9, 2026. Apply `connIdle: 3600`, `handshake: 30`, socket `tcpKeepAliveIdle: 90`
and `tcpUserTimeout: 180000` (milliseconds), plus XHTTP
`xmux.hKeepAlivePeriod: 25` (seconds), across seven O3-managed panels.
Preserve half-close limits, accounting flags, users, inbounds, routes,
country outbounds and all other settings. The saved panel templates are the
source used for future O3 worker replacements.

Scope is discovered from O3-enabled panels and registered worker containers on
active physical servers. Draining servers and the non-O3 AEX-TUN/SANLY-TUN panels
are excluded. Current scope is six servers and 48 worker containers, including
Premium's separate reverse-tunnel workers. PasarGuard core IDs come from the
existing managed registration names (`-c1`, `-c62`); mutations use stable remote
node IDs. No worker registration is recreated or renamed.

`policy.py` contains the isolated transformation. `run.py` backs up complete
settings privately in `/app/data/o3-xray-resilience-20261109/`, journals an intent
before each mutation, acquires maintenance leases for all affected servers and
applies one panel at a time. HTTP mutations are never retried implicitly after
an uncertain response. Verify before attempting any manual recovery.

Marzban/Marzyar core PUT automatically restarts the master and connected nodes;
that panel behavior was explicitly accepted by the operator. PasarGuard saves
with `restart_nodes=false`, then reconnects only registered O3 nodes once, in a
bounded batch. KOVIRA updates its master template for future workers and modifies
the policy and transport defaults in each existing worker's own template, preserving its distinct
identity, clients and country routing. Restart a worker's Xray only if template
update did not already apply it.

The read-only baseline includes Xray process IDs and customer listeners. Xray
policy-wrapper processes are identified by their executable, not only their
command-line spelling. On audit-enabled workers, `/proc/PID/fd/3` contains the
actual applied Xray config; only sanitized policy and transport checks are reported. Native 3x-ui
workers also expose the generated runtime config. Plain stdin workers are
verified through saved master config, changed process ID and customer listener
stability. Require three consecutive samples after each panel change. Random
internal RPC listener ports are excluded from the preserved customer-port set.

The earlier 1800-second rollout found and cleared a duplicate Premium Xray
process; this rollout began with 48 singular healthy workers. The
runner permits one journaled container restart only for a worker with a duplicate
in the original baseline, so an orphan cannot keep serving the old policy.
Everything else is restarted through its panel's normal core/node interface.

Run `run.py inventory` once before changes, then `run.py canary` for Netping and
`run.py all` for the remaining scope. Keep the original baseline when resuming.
`journal.json`, before snapshots, verified runtime snapshots and controller audit
events retain evidence. Never print complete core configs or worker credentials.

The legacy `ops/scripts/optimize_o3_cores.py` defaults match this profile so a future
optimization pass will not clamp the new timeout back to the previous values.

Tests: `python3 -m unittest discover -s ops/integrations/idle_policy -p 'test_*.py'`.

This extends Xray application idle tolerance. It does not override CDN timeouts
or turn an idle HTTP/2 PING into application data.

Native 3x-ui stores transport settings separately from the Xray template.
`native_streams.py` updates only `inbounds.stream_settings` with optimistic
concurrency guards and private before snapshots. The master scope uses existing
O3 native node IDs and five managed source ports; workers use their own dedicated
PostgreSQL databases in `o3-xui-postgres`. Client settings and membership tables
are never rewritten. The SQLite helper is retained for its isolated preservation
test and is not the deployed worker backend.

Verify exported XHTTP subscription URIs as well as runtime settings. XMUX is a
client-side setting: users must refresh subscriptions to receive it. Server
socket options do not configure the client-to-CDN socket. Nginx is unchanged.

Runtime verification checks server policy and socket options independently of
client XMUX export checks. Native 3x-ui intentionally omits client-only XMUX from
its generated server config. A broken HTTP chunk terminator is tolerated only
for a strictly read-only native endpoint when its entire response still parses
as a successful JSON document; truncated JSON remains an error.
