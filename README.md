# O3 controller

## Repository layout

- `src/control_api/` is the clean MehrControl API rewrite. New application
  behavior belongs here.
- `legacy/` contains compatibility code still required by the deployed O3
  controller. It is migration input, not a destination for new code.
- `ops/` contains deployment, maintenance, migration, and bundled tool assets.
- `tests/` holds compatibility and rewrite tests; `docs/` holds design and
  operating documentation.

Keeping these boundaries explicit lets the rewrite shrink `legacy/` instead
of adding another layer to the old controller.

O3 is an accessibility layer in front of services. It owns stable public
endpoints, observes reachability, and changes the path beneath those endpoints
without making panels part of O3 itself. Marzban, PasarGuard, Marzyar, and
3x-ui are integrated origins whose inventory and workloads O3 can operate.

Every server accepting customer traffic is an **edge**. An individual route
through an edge has one of three modes:

- `local`: the edge sends traffic to a container on the same server;
- `peer`: the edge forwards traffic to another O3 server;
- `external`: the edge forwards traffic to a target outside the O3 fleet.

`physical` and `relay` remain internal agent capability names during the
compatibility migration. In the product language they mean
**container-capable edge** and **forwarding-only edge**; they do not define the
mode of every route on that server.

The controller records a normalized snapshot of connected services:

- panel/API health;
- nodes, addresses, ports, versions, and status;
- every inbound in every core, including protocol, listen address, port,
  network, and security;
- panel host records;
- scan errors and timestamps.

Production releases are pulled from the protected `production` branch and
promoted through warm blue/green web slots without restarting Caddy. Runtime
data is kept outside Git, every candidate runs its committed tests before it
can touch the inactive slot, and failed revisions are quarantined. See
[`docs/git-production-deployment.md`](docs/git-production-deployment.md).

For managed panels, O3 reconciles node containers on container-capable edges
and compiles edge-to-backend routes. A 3x-ui panel supports three explicit
modes:

- `external` keeps direct forwarding to its existing target;
- `native-canary` preserves that data path while O3 provisions version-matched
  workers and registers them through 3x-ui's native node API;
- `native` is reserved for the later, explicit inbound/data-path migration.

Native workers use pinned HTTPS, scoped `node-sync` tokens, and one shared
PostgreSQL service per container-capable edge with a separate database/user per panel.
O3 copies only node-relevant runtime/Xray settings; panel identity, admin
credentials, certificates, bots, and subscription settings stay unique.

## Port layout

The current cluster uses `3YPII`:

- `3` is the cluster/range;
- `Y` is a backend server digit for managed services or a destination slot for
  external panels;
- `P` is the panel's active O3 routing slot;
- `II` is the stable two-digit inbound ID.

Container-capable edges install all `Y` aliases only for managed-container
workloads. Forwarding-only edges preserve `Y` and can route either to an O3
peer or directly to an external destination. Ranges `4xxxx` and `5xxxx` remain
available for future O3 clusters.

External panel DNS and host ports are changed only when an operator explicitly
enables O3 management for a host. Original values are retained for reversal.

Inventory panel numbers are permanent and never renumbered. O3 participation
is independently switchable at panel, core, and inbound scope. Disabling a
panel keeps it in inventory, removes its explicit O3 workloads/routes and panel
node registrations, then releases only its reusable `P` routing slot after all
agents acknowledge cleanup. Core and inbound switches do not release the panel
slot. A scope with managed hosts must be reverted before it can be disabled.

## Run locally

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
cp ops/config/o3.example.yaml ops/config/o3.yaml
python3 -c 'import uuid; print(uuid.uuid4())'
# Put the UUID and panel credentials/API token in ops/config/o3.yaml or env vars.
O3_ROOT_UUID=... uvicorn o3_controller.app:create_app --factory --host 127.0.0.1 --port 30000
```

The read-only dashboard and API are under `/<root-uuid>/`. The health probe is
at `/healthz`. The first API surface is:

```text
GET  /<root-uuid>/api/v1/overview
GET  /<root-uuid>/api/v1/panels
POST /<root-uuid>/api/v1/scan
```

The root UUID is an access capability, so it must be treated as a secret and
should be served through HTTPS. It remains a compatibility route while the
controller moves enrollment to MUID account tokens.

## Account-scoped auto enrollment

Configure `O3_ACCOUNT_ID` and `O3_ACCOUNT_SECRET` as a MUID account token: a
6–12 character lowercase Base36 ID and an exactly 43 character Base62 secret.
The durable token is accepted only when issuing a short-lived, single-use
enrollment grant; it is never persisted on an agent.

```bash
curl -fsSL https://control-api.mehrnet.com/agent/install \
  | sh -s -- --auto-provision \
      --api-url https://control-api.mehrnet.com \
      --api-token '<account-id>:<account-secret>' \
      --role auto
```

The first-stage script accepts `auto`, `server` (`physical`), or `relay`. It
downloads the privileged stage before invoking `sudo`, so non-root users do
not need to place the account token in a root shell. Auto nodes remain outside
the routable fleet while the controller validates agent identity, samples CPU
and memory, and runs parallel TCP probes to existing physical peers. The
effective role is then applied through ordinary desired state. Legacy UUID
URLs and already-installed agent credentials remain valid throughout the
migration.

## Traffic metering

O³ agents meter forwarded traffic in the kernel with nftables counter maps.
The controller polls cumulative counters and stores only monotonic deltas in
three independent layers:

- raw samples retained for 24 hours;
- materialized five-minute rollups retained for 30 days;
- cumulative totals that are never pruned.

Every customer-facing route declares whether it is canonical edge traffic.
Direct physical ingress and relay ingress are counted per public port,
protocol, panel, core, and inbound. Future backend peer hops must be marked as
non-canonical capacity telemetry so they are not added twice. Shared hostnames
using the same ingress IP/port/protocol are reported as one host group because
the kernel cannot truthfully distinguish them. Counter resets establish a new
baseline while controller totals remain intact.

## Event notifications

Panel-scoped notification destinations subscribe to typed controller events.
Telegram is the first provider and `subscription.version.updated` is the first
event. Version announcements support multiple independently enabled recipients,
custom plain-text templates, secret-preserving token edits, send/delete tests,
and an audit log for every recipient attempt. Delivery failure never rolls back
an already-applied panel revision.

Available version-template variables are `{panel_name}`, `{panel_id}`,
`{old_version}`, `{new_version}`, `{changes}`, `{change_count}`, `{scan_id}` and
`{updated_at}`. Provider and event boundaries are separate so future backend
updates and policy events can reuse the same destination, template, and
delivery-log infrastructure.

## Xray access telemetry

Physical O³ agents can tail the Docker JSON logs of their managed Xray node
containers directly. They parse only Xray access records, begin at the end of
each existing log, and send gzip-compressed, monotonically sequenced batches to
the controller. Pending batches and file cursors are persisted atomically, so
an agent restart neither blocks kernel forwarding nor requires replaying the
container's full log. Collection failure is isolated from reconciliation.

The controller authenticates each upload with the zone token, deduplicates it
by agent installation and boot sequence, and atomically increments minute
counters. Closed minutes are folded into hourly summaries and closed hours into
daily summaries. Detail and summaries share a root-configurable retention
period (24 hours by default, 168 hours maximum). Controller storage defaults to
a conservative 768 MiB logical quota; each agent has a 128 MiB bounded spool.
Oldest detail is removed first when either bound is reached, and sequence gaps
remain visible for auditing.

Access collection settings and status are available at
`GET/PUT /<root-uuid>/api/v1/settings/access-logs`. Enabling the collector does
not rewrite a panel core. Xray access output must be enabled separately only
after every target container has bounded Docker logging; this separation keeps
an observability rollout from causing an implicit core restart.

The panel information modal loads compact per-user, source, inbound, and
destination/port counters on demand from
`GET /<root-uuid>/api/v1/panels/<panel-id>/access-activity`. An empty Xray
identity is retained and displayed as `Unknown / unauthenticated`; it is not
silently discarded. This stream does not claim to cover packets rejected
before Xray emits an access record. Edge/NAT attempt counters must remain a
separate ingress signal and must not be timestamp-correlated into an
authenticated user identity for automatic penalties.
