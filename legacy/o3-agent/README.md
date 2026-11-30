# O3 Agent

O3 Agent is the data-plane and container reconciler for an O3 node. A single
binary can run as a `physical` server or a `relay` node.

## Data plane

The agent does not proxy connections in userspace. It compiles the complete
`10000-59999` customer routes and `60000-62999` container-management routes into two
nftables maps (TCP and UDP), then
replaces the `ip o3_agent` table in one nft transaction. Lookup is performed
in-kernel and is independent of the number of concurrent connections.

- `local` routes DNAT directly to a panel node container's fixed bridge IP and
  preserve the client source address.
- `relay` routes DNAT to a physical node, mark those flows, and masquerade them
  so return traffic always traverses the relay.
- The controller must resolve physical node names to IPv4 addresses before it
  sends desired state. DNS is deliberately absent from the packet path.

For 100k concurrent flows, conntrack memory, NIC capacity, packet rate, and the
physical server's return path matter more than agent CPU. The included sysctl
profile allows roughly one million tracked flows; measure
`nf_conntrack_count`, softnet drops, and NIC queues before increasing it.

## Reconciliation safety

- Every desired state has a monotonically increasing generation and content
  hash.
- `POST /v1/plan` validates and previews without changing the host.
- `PUT /v1/state` is disabled unless `O3_APPLY=true`.
- Duplicate protocol/port routes, unresolved targets, invalid port ranges, and
  stale generations are rejected.
- Containers carry an `o3.spec-hash` label. Unchanged containers are not
  restarted.
- New containers are initialized with bounded parallelism (default: 2).
- Changed containers require explicit `recreate: true`; replacement is
  health-checked and the prior container is restored if startup fails.
- Container pruning is not supported in v1. An omitted panel is never silently
  deleted.
- The last applied state is restored after reboot before the API starts.

## API

All `/v1/*` endpoints require `Authorization: Bearer <token>`.

```text
GET  /healthz
GET  /v1/status
POST /v1/plan
PUT  /v1/state
```

Example:

```bash
curl -sS -H "Authorization: Bearer $O3_API_TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @examples/physical.json \
  http://node:63003/v1/plan
```

The agent API contains container credentials in desired-state requests. Port
63003 must be restricted to the controller IP with `O3_ALLOWED_CIDRS` and at
the provider firewall, or carried over a private/WireGuard network. Do not
expose bearer-authenticated plain HTTP to an untrusted path.

## Upgrades

Use the controller's per-zone **Safe upgrade** command for routine agent
updates. It downloads a checksum-pinned binary, atomically replaces only
`/usr/local/bin/o3-agent`, restarts only `o3-agent.service`, and verifies that
the node identity, applied generation, policy hash, and route count survived.
The previous executable is retained at
`/var/lib/o3-agent/bin/o3-agent.previous` and is restored automatically when
verification fails.

Access and sampled NAT events use an acknowledgement-based disk spool under
`/var/lib/o3-agent/access-spool`. A batch is removed only after the controller
acknowledges its final sequence. Controller failovers, timeouts, duplicate
uploads, and routine agent upgrades therefore replay safely instead of losing
accepted events. Agent shutdown takes a final Docker-log and edge snapshot,
seals it with `fsync`, and waits for that flush before systemd replaces the
process. The persisted installation identity, source cursors, NAT counters,
and lifetime drop counters remain under `/var/lib/o3-agent` across upgrades.

This guarantee is bounded by the configured spool retention and size (24 hours
and 128 MiB by default). If a controller remains unavailable beyond either
limit, the oldest batches are deliberately pruned and the resulting event loss
is exposed through `access_logs.dropped_events` and `dropped_batches`.

The configured size is a guaranteed baseline when disk headroom permits. The
agent can expand the active spool up to 512 MiB, but always reserves the larger
of 2 GiB or 10% of the filesystem for the operating system and data plane. It
reports configured/effective capacity, utilization, queue age, upload age, and
pressure at 50%, 75%, and 90%. Under pressure, unauthenticated rejected noise
is evicted before accepted traffic, exact NAT mappings, or authenticated user
events. Malformed batches are moved to `access-spool/quarantine` and surfaced
as a critical warning instead of blocking every later batch. Quarantine is
bounded to 64 MiB and the configured retention period.

Do not use `install.sh` for routine updates. It is the bootstrap/repair path
and may install host packages, apply sysctls, or repair Docker networking.
Restarting the agent itself does not remove nftables or conntrack state, so the
kernel data plane continues forwarding during a safe upgrade.

Mutating container operations are paced three seconds apart by default. This
prevents simultaneous image decompression, starts, and replacements from
creating a host-wide CPU spike while keeping no-op reconciliation and nftables
route cutovers immediate. Set `O3_CONTAINER_STAGGER` in `/etc/o3-agent.env`
to another Go duration such as `5s`, or `0s` to disable pacing. This controls
O3 lifecycle work; Marzban/PasarGuard user-list pushes are scheduled by their
respective masters and are not periodic O3 reconciliation jobs.

## Port encoding

The agent treats encoded ports as controller-owned identifiers and only
enforces the reserved range. For `31583`, the controller can interpret:

```text
3 | 1 | 5 | 83
    |   |   +-- two-digit inbound ID
    |   +------ panel ID
    +---------- physical node ID
```

The destination port is explicit in desired state; the agent never guesses it
from decimal digits. This keeps the wire format evolvable and prevents a bad
decode from routing traffic to an unintended service.

ID `00` should be reserved by the controller for a panel node's management
API. Public Xray inbound IDs should use `01-99`. Both are ordinary explicit
routes to the agent; this convention keeps controller-to-node API traffic and
customer traffic in the same deterministic addressing scheme without Docker
published ports.

## Shared O3 Xray runtime

Physical agents can manage one additional Xray process with panel-scoped VLESS
and Shadowsocks listeners. The agent owns its container lifecycle and explicit
TCP/UDP host bindings. Its management API remains loopback-only and is exposed
to the controller only through the authenticated agent API. User snapshots and
cumulative Xray counters are scoped by panel; the controller attributes usage
to the panel and bills through the existing Ozone meter. The shared runtime
does not settle balances or apply quota multipliers. See
[shared-node/README.md](shared-node/README.md) for deployment and billing flow.
