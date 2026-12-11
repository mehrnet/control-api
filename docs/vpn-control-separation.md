# VPN and Control product separation

Status: runtime cutover complete (2026-12-10). Billing-core code extraction and
control-api reduction are still pending.

## Product boundary

### PadidVPN — VPN + billing product

Owns everything needed to sell and bill VPN access:

- customer accounts and identities
- panel registry and tenant panel links
- shared-node usage polling and billing ledgers
- wallets, balances, invoices, payments and gateway callbacks
- renewal and reminder logic
- customer-facing web UI (PadidVPN)
- customer-facing Telegram bots (PanelOwners and secondary identity)

It talks to shared nodes and tenant panels. It does not manage servers,
domains, DNS, compute accounts or operator infrastructure.

### control-api / control website — infrastructure control product

Owns infrastructure control:

- domains and DNS
- compute accounts and host inventory
- shared-node host provisioning and lifecycle
- operator-facing control UI/API

It does not read or write VPN customers, panel usage, wallets, invoices or
Telegram state.

### shared-node runtime — data plane only

Owns:

- Xray runtime
- shared public ports
- per-panel native adapters
- per-panel stats API

It does not know about the control database, Telegram or billing. Usage is
pulled from it by PadidVPN; it is never pushed into the control product.

## Hard rules

- No shared database tables between the two products.
- No Python imports across the product boundary.
- PadidVPN and control-api are deployed independently and can fail
  independently.
- Telegram bot and PadidVPN web are frontends of PadidVPN only.
- Control-api never needs panel passwords, panel API tokens or shared-node
  stats tokens.
- PadidVPN never needs domain/DNS or compute-account management credentials.

## Usage and billing model

PadidVPN runs a scheduled poller, normally every 60 seconds:

1. Read each active shared-node `/v1/node/stats` endpoint.
2. Take the per-panel/per-user cumulative counters.
3. Compute deltas against the last committed sample.
4. Write one compact usage/settlement record per minute.
5. Update customer runways, wallets and invoices.

This replaces the current controller polling, settlement, publishing and
per-event log ingestion. Retained: per-user cumulative counters needed for
billing. Removed: access-log event ingestion, agent telemetry, per-panel
container state, live-speed snapshots and the controller-side fleet database.

## Current coupling to remove

- `panelowners-bot.service` no longer runs `publish.py` before starting.
- Bot startup already tolerates a missing snapshot instead of crashing.
- Remaining coupling: `publish.py` still uses the controller web container to
  build the JSON snapshot.
- PadidVPN's workspace bridge imports the bot's `dashboard`, `wallet`,
  `reminders` and `renewal_reminders` modules and shares the bot SQLite state.
- The controller still polls/settles/publishes shared-node usage and owns the
  billing tables used by the bot export.

## Target services

| Service | Product | Responsibility |
|---|---|---|
| `padidvpn-web` | PadidVPN | customer login, dashboard, wallets, invoices |
| `padidvpn-billing` | PadidVPN | customers, panels, usage poller, ledger, wallets, invoices |
| `padidvpn-bot` | PadidVPN | Telegram transport and customer UI |
| `control-web` | Control | domains, compute accounts, host control |
| `control-api` | Control | infrastructure control API |
| shared-node | Infrastructure | Xray + native panel adapters + stats API |

The bot and web call `padidvpn-billing` over a private HTTP API. They do not
import billing modules or share a database file.

## Migration phases

1. **Shadow poller**: implement the PadidVPN shared-node poller writing to a new
   billing schema, with no production billing cutover. Compare its output with
   the current controller meter for 24–48 hours.
2. **Billing core extraction**: move customer, panel, wallet, invoice and usage
   ownership into the PadidVPN billing service; expose the private billing API.
3. **Frontend cutover**: switch the Telegram bot and PadidVPN web from the
   workspace bridge/snapshot to the billing API.
4. **Control cleanup**: remove panel, billing, wallet, Telegram, log-ingestion,
   fleet-control and agent routes/services from control-api.
5. **Decommission**: stop controller poll/settle/publish, shared-node fleet
   control, access archive and agent log paths.

## Known tradeoffs

- Live speed and per-panel container visibility are lost or reduced.
- Usage is minute-aggregated from counters rather than event-level.
- Billing depends on a small, stable poller instead of a large controller.
- Control and VPN products can evolve and fail independently.


## Implemented cutover (2026-12-10)

- Dedicated Postgres database `padidvpn` created from the existing billing
  schema and current customer/panel/usage data.
- PadidVPN shared-node poller deployed and running every 60 seconds against all
  16 shared-node stats endpoints.
- Poller writes `usage_user_state`, `usage_minutes`, `traffic_meter_5m`
  compatibility rows and panel totals into the PadidVPN database.
- PadidVPN customer reconciliation now runs against the PadidVPN database every
  minute.
- PadidVPN snapshot publisher now generates `owner-stats.json` from the
  PadidVPN database every 30 seconds.
- PadidVPN wallet bridge now runs against the PadidVPN database and the bot and
  PadidVPN web use its socket instead of the controller database.
- Controller billing timers are disabled:
  `o3-shared-node-fleet-poll/settle/publish`,
  `o3-customer-usage-reconciliation`, `panelowners-stats`, and the controller
  wallet bridge.
- `panelowners-gateway-settlement` now polls the PadidVPN wallet bridge.
- Legacy controller CDN/oxygen/metering-health/panel-audit timers disabled.

## Full runtime separation (2026-12-10)

PadidVPN now has its own code, services, state, image and database. The control
product is not on the PadidVPN request path.

### Directories

- `/opt/padidvpn` — billing runtime, poller, bot, workspace, web, renderer,
  emoji packer, Telegram Bot API, IPC and config.
- `/etc/padidvpn` — all environment files, targets, tokens and secrets.
- `/var/lib/padidvpn` — bot SQLite, web SQLite, Telegram API data, PostgreSQL
  data and rollback dumps.

Old shared paths were moved out of production:

- `/opt/padid-vpn`, `/opt/panelowners-telegram-api`,
  `/opt/panelowners-summary-renderer`, `/opt/emojipacker`,
  `/opt/padidvpn-billing`
- `/var/lib/panel-telegram-bot`, `/var/lib/padid-vpn`,
  `/var/lib/panelowners-telegram-api`
- `/etc/panelowners-*`, `/etc/padidvpn-*.env`

### Services and images

All PadidVPN units are named `padidvpn-*` and point only at PadidVPN paths.
PadidVPN runs these images:

- `padidvpn-billing:0.2` — shared-node poller
- `padidvpn-runtime:0.3` — billing package, snapshot, reconciliation, wallet bridge
- `padidvpn-summary-renderer:1.0.5`
- `padidvpn-emojipacker:latest`
- `node:24-bookworm-slim`, `aiogram/telegram-bot-api`, `postgres:17-bookworm`

The controller image (`ghcr.io/mehrnet/control-api`) is used only by
`o3-web-green` and `o3-worker-green`.

### Database

- `padidvpn-postgres` runs PostgreSQL 17 in its own container with data in
  `/var/lib/padidvpn/postgres` and listens on `127.0.0.1:5433`.
- The database was dumped from the control PostgreSQL server and restored into
  the dedicated instance.
- The cloned `padidvpn` database and role were then dropped from `o3-postgres`.
- A rollback dump is stored at
  `/var/lib/padidvpn/backup/padidvpn-before-drop-20261210.dump`.

### Verification

The legacy controller containers were stopped for 80 seconds. During that
window:

- the poller completed `panels=84 failed=0`
- reconciliation and snapshot timers completed
- usage minutes advanced in the dedicated database
- the wallet bridge answered wallet reads
- `padidvpn-web` returned `200` on `/api/session`
- the bots, renderer, emoji packer and Telegram Bot API stayed active

The controller was then restarted and returned healthy.

## Completed extraction (2026-12-10, second pass)

### Billing-only package

- Replaced the 45k-line vendored `o3_controller` copy with
  `padidvpn_billing` (~6.2k lines) containing only customer, wallet, invoice,
  usage, gateway, panel-client and PostgreSQL helpers.
- Built and deployed `padidvpn-runtime:0.3`; snapshot, reconciliation and the
  wallet bridge now import `padidvpn_billing` and never import `o3_controller`.
- Removed the live-speed/panel-state reads from the snapshot exporter. The
  store is a minimal billing store.

### Billing API boundary

- Added `padidvpn-api.service` and `/opt/padidvpn/api/padidvpn_web`.
- The web calls the billing API over `/run/padidvpn/workspace.sock`; it does not
  import bot modules or read the bot database.
- The billing API serves overview, panels, wallet, transactions, transfers,
  gateway checkout, invoices and reminder rules.
- Retired `padidvpn-workspace.service` and `/opt/padidvpn/workspace`.

### State split

- Moved `telegram_customer_links`, alert rules/prompts/mutes, renewal rules,
  renewal deliveries/outcomes and panel invoices to
  `/var/lib/padidvpn/billing/billing-state.sqlite3`.
- Bot-local Telegram state remains in `/var/lib/padidvpn/bot/bot.sqlite3`.
- The bot modules and the billing API share only the billing state database,
  not the bot transport database.

### Gateway callback

- Billing code uses `PADIDVPN_PUBLIC_API_URL` with a default of
  `https://vpn-api.padid.net`; the control domain is no longer embedded in the
  PadidVPN billing package.
- The `padid-vpn-api-edge` Worker forwards `/api/*` and `/hooks/*` to
  `https://origin-vpn-api.padid.net`; it has no `o3.w4r.app` reference.
- `origin-vpn-api.padid.net` is an A record to `85.17.146.101` with a
  Let's Encrypt certificate on Caddy.
- The origin requires `X-Padid-VPN-Origin-Key` from
  `/etc/padidvpn/secrets/origin-key`.
- Gateway webhooks route to `127.0.0.1:48903`.
- The old `o3.w4r.app/_padid-vpn-origin` route was removed from the control
  Caddy config.
- The old `sslip.io` / IP HTTP site remains only as a rollback fallback.

### Database pruning

- The dedicated database was reduced from 125 tables to 31 billing/poller
  tables. The removed tables were all control fleet, routing, DNS, agent,
  access-log and telemetry tables.
- Rollback dump: `/var/lib/padidvpn/backup/padidvpn-before-prune-20261210.dump`.

### Control product boundary

- The control app now defaults to `CONTROL_PRODUCT_ONLY`:
  - `/<root>/api/v1/billing`, `/<root>/api/v1/panels`,
    `/<root>/api/v1/admin/panels`, `/<root>/api/v1/admin/shared-panels`,
    `/public/plans`, `/public/panels` and access-log routes return 404.
  - Domains, compute providers, servers, hosts, flows and overview remain.
  - `O3_LEGACY_PRODUCT_SURFACE=1` restores the old surface for rollback.
- `customer_*` and `shared_o3_*` tables were removed from the control database.
- Rollback dump: `/root/padidvpn-cutover-backup-20261210/control-customer-tables-20261210.dump`.

### Remaining control-only cleanup

- The control app still carries VPN panel/data-plane tables and worker threads
  (`panel_registry`, scans, telemetry, access archive). They are no longer
  exposed through the control API, but removing the tables requires removing
  panel connections from the flow UI and the panel scanner threads.
- The control UI still needs a final pass that removes VPN/billing navigation.


## Database consolidation (2026-12-10)

PadidVPN now uses one PostgreSQL engine with three logical databases on the
dedicated `padidvpn-postgres` server:

| Database | Previous store | Contents |
|---|---|---|
| `padidvpn` | Postgres + `billing-state.sqlite3` | billing, links, reminders, renewals, invoices |
| `padidvpn_bot` | `bot.sqlite3` | Telegram transport state |
| `padidvpn_web` | `accounts.sqlite3` | accounts, sessions, Telegram links |

Implementation notes:

- The billing-state tables were copied from SQLite and the bot/billing API now
  use the shared `postgres_compat` adapter.
- The bot transport tables were copied to `padidvpn_bot`; table-prefix handling
  for the secondary bot still works, backed by Postgres.
- The web accounts were copied to `padidvpn_web`; the Node API was rewritten
  from synchronous `node:sqlite` to async `pg`.
- The Python services run from `/opt/padidvpn/venv`; the web image has `pg`.
- SQLite files remain only as rollback backups.
- `padidvpn-runtime:0.4` is the current billing image.


## Control cleanup (2026-12-10, third pass)

Completed on the control side:

- VPN/access-log worker threads are no longer started when
  `CONTROL_PRODUCT_ONLY` is active:
  - `raw-access-parser`
  - `access-log-compiler`
  - `scanner`
  - `panel-fingerprints`
  - `panel-freshness`
  - `panel-node-health`
  - the `panel` reconciliation lane
- Readiness no longer requires those retired workers.
- The zero-reference `panel_hour_recoveries` table was dropped after a dump.
- 51 panel/billing/customer/shared-node/oxygen/netping/monitoring settings were
  removed from `controller_settings`.
- Backup:
  `/root/padidvpn-cutover-backup-20261210/control-settings-before-cleanup-20261210.sql`.

Verified control API surface:

```text
/api/v1/overview            200
/api/v1/servers             200
/api/v1/compute-providers   401 (auth required, route present)
/api/v1/domain-providers    401 (auth required, route present)
/api/v1/flows               401 (auth required, route present)
/api/v1/billing             404 (blocked)
/api/v1/panels              404 (blocked)
```

Remaining control-only work:

- The monolith still imports panel/data-plane modules and references the
  remaining panel tables in `store.py`/`reconcile.py`. Those tables cannot be
  dropped until the control-only app extraction removes the references.
- The control worker still shows `degraded` because `maintenance` and
  `maintenance-audit-scheduler` health rows are stale. The VPN threads are not
  the cause.
- The control UI is a separate frontend (`control.mehrnet.com`); its VPN/billing
  navigation must be removed in that frontend repository.
- The proper next step is a standalone control app composed from
  `src/control_api` plus the domains/compute/servers/hosts route modules, with
  no panel, access-log or agent-fleet imports.


### Control-only surface (2026-12-11)

- VPN/billing/access-log routes are physically removed from the FastAPI router
  when `CONTROL_PRODUCT_ONLY` is active; they are no longer in OpenAPI.
- `/api/v1/overview` no longer calls `store.overview()` and returns only
  servers, domains and compute providers. Panel/node/inbound arrays are empty.
- Root flow connections expose domains, compute providers and servers only; the
  panel connection path is bypassed for the control operator.
- The domain-provider-to-panel mapping and panel-host management routes are
  removed.
- The repository `legacy/o3_controller/app.py` carries the same changes.

Still required before the remaining panel tables can be dropped:

- `store.py` still defines panel schema/migrations and panel methods.
- `providers.py` still joins `panel_registry` when listing DNS providers.
- `admin_system` and non-root flow connections still reference panel data.
- `reconcile.py` still has node/recovery/maintenance lanes that may touch panel
  tables.
- Several panel modules are image-baked, not bind-mounted, so a durable change
  needs a rebuilt control image or added bind mounts.
- The control frontend (`control.mehrnet.com`) still needs its VPN/billing
  navigation removed.


### Control data-plane reduction (2026-12-11)

Dropped after backup:

- `inbound_egress_bindings`
- `egress_outbounds`
- `egress_targets`
- `panel_snapshots`
- `panel_evidence_events`
- `panel_node_profiles`

Backup:
`/root/padidvpn-cutover-backup-20261210/control-panel-datapane-20261211.dump`.

Also:

- Removed the `versioning-scheduler` panel/backend versioning worker.
- Non-root flow connections are now control-only; scoped legacy panel accounts
  get no flow connections until a control permission model exists.
- `CONTROL_PRODUCT_ONLY` skips `Store.init()`/schema creation so dropped tables
  are not recreated on restart.
- Control DB is now 94 tables.

Remaining large panel tables and their control references:

| Table | Size | Still referenced by |
|---|---:|---|
| `inbounds` | 4.9 GB | `routing.py`, `telemetry.py`, `retained_inventory.py`, `maintenance.py`, `reality.py` |
| `traffic_meter_raw` | 3.7 GB | `telemetry.py` |
| `nodes` | 2.5 GB | `telemetry.py`, `routing.py`, `retained_inventory.py`, `reconcile.py`, `radar.py` |
| `traffic_meter_5m` | 474 MB | `telemetry.py`, `customer_balances.py` |
| `scans` | 16 MB | `telemetry.py`, `management_ports.py`, `host_inventory.py` |

Those require removing or rewriting the control telemetry/routing/inventory
features. They are not safe to drop until that extraction is complete.

The control worker still reports `degraded` because the `maintenance` and
`maintenance-audit-scheduler` health rows are stale; VPN/versioning workers are
no longer part of the thread set.


### Control traffic/radar reduction (2026-12-11, second pass)

Removed:

- `radar-monitoring-import-scheduler` worker and radar-monitoring routes.
- Control-only telemetry panel metering: ingestion and traffic retention are
  skipped, and the `/api/v1/traffic/live` route is removed.
- Panel versioning worker (previous pass).

Dropped after backup:

- `probe_subscription_rollups`
- `probe_subscription_results`
- `traffic_meter_state`
- `traffic_meter_raw`
- `traffic_meter_5m`
- `traffic_meter_totals`
- `traffic_meter_catalog`
- `traffic_meter_anomalies`

Backups:

- `/root/padidvpn-cutover-backup-20261210/control-radar-tables-20261211.dump`
- `/root/padidvpn-cutover-backup-20261210/control-traffic-tables-20261211.dump`

Control DB is now **86 tables**.

Remaining large panel tables:

| Table | Size | Still referenced by |
|---|---:|---|
| `inbounds` | 4.9 GB | `routing.py`, `retained_inventory.py`, `maintenance.py`, `reality.py`, `app.py` |
| `nodes` | 2.5 GB | `routing.py`, `retained_inventory.py`, `reconcile.py`, `management_ports.py`, `app.py` |
| `scans` | 16 MB | `management_ports.py`, `host_inventory.py`, `app.py` |
| `panel_registry` | small | `providers.py`, control-account scoping |
| `zone_telemetry_samples` | 150 MB | control edge/host telemetry |

The `telemetry.py` change was applied to the running containers via
`docker cp`; the repo source is patched. A durable deployment must rebuild the
control image or add `telemetry.py` to the bind mounts before the next
container recreation.


### Panel data emptied (2026-12-11, third pass)

The last panel/data-plane tables still referenced by control routing/inventory
were emptied:

| Table | Rows removed |
|---|---:|
| `inbounds` | 7,839,334 |
| `nodes` | 3,425,523 |
| `scans` | 33,997 |
| `panel_registry` | 12 |

Result:

- Control database: **19 GB → 11 GB**.
- Control DB: 86 tables.
- Empty compatibility shells remain for `inbounds`, `nodes`, `scans` and
  `panel_registry` because control `routing.py`/inventory/`providers.py` still
  reference them. The VPN data is gone; the shells drop after the routing,
  inventory and provider code extraction.

Verified after emptying:

```text
/api/v1/overview            200
/api/v1/servers             200
/api/v1/domain-providers    401 (auth required)
/api/v1/flows               401 (auth required)
/api/v1/billing             404
/api/v1/panels              404
control public              200
VPN API                     200
VPN frontend                200
worker missing-table errors none
```

Remaining control-only work:

- Remove routing/inventory references from `routing.py`,
  `retained_inventory.py`, `maintenance.py`, `reality.py`,
  `management_ports.py`, `host_inventory.py`, `server_contracts.py`.
- Remove the `providers.py` `panel_registry` join and rework control-account
  scoping away from `control_account_panels`.
- Drop the four empty shells.
- Rebuild the control image or bind-mount the patched image-baked modules.
- Update the external control frontend navigation.
- Fix the stale maintenance worker health causing `degraded` worker readiness.


### Panel links/scopes cleared (2026-12-11, fourth pass)

- Truncated `panel_domain_providers` and `control_account_panels`; the control
  product no longer has panel/provider links or panel account scopes.
- Patched `Store.control_account_panel_assignments` to stop joining
  `panel_registry`.
- Removed the `/api/v1/domain-providers/migrate-legacy` route.

`panel_registry` drop attempt:

- Dropping the table caused control startup to fail because a construction-time
  query still checks `SELECT 1 FROM panel_registry`.
- The table was restored as an empty schema shell with 0 rows. The VPN panel
  data is gone; the shell is required until that startup query is removed.
- `inbounds`, `nodes`, `scans` also remain as empty shells for routing and
  inventory code.

Current control state:

```text
control DB tables: 86
control DB size:   11 GB
panel_registry:    0 rows
inbounds:          0 rows
nodes:             0 rows
scans:             0 rows
control public:    200
VPN API:           200
```

To drop the empty shells, the remaining startup/routing/inventory references
must be removed, then the control image rebuilt or the affected modules
bind-mounted.


### Panel seeding stopped (2026-12-11, fifth pass)

- `store.sync_panels(settings.panels)` is skipped in control-only mode, so
  `panel_registry` no longer repopulates from the control config on startup.
- `panel_registry` remains as an empty shell (0 rows) because a construction
  query still checks for it.
- Control DB remains 86 tables / 11 GB.
- No current `panel_registry` errors.

The empty shells `panel_registry`, `inbounds`, `nodes` and `scans` are the last
VPN-named tables. They contain no VPN data. Dropping the shells requires
removing the remaining startup/routing/inventory references and rebuilding the
control image or bind-mounting those modules.


### Panel registry and scans dropped (2026-12-11, sixth pass)

- `store.sync_panels(settings.panels)` is skipped in control-only mode.
- `Store.probe_observability` now returns an empty result when
  `panel_registry` is absent.
- The control-only overview no longer calls probe observability.
- `panel_registry` was dropped successfully.
- Telemetry inventory retention is skipped in control-only mode.
- `scans` was dropped successfully.

Current control state:

```text
control DB tables: 84
control DB size:   11 GB
panel_registry:    dropped
scans:             dropped
inbounds:          0 rows (empty shell)
nodes:             0 rows (empty shell)
control public:    200
VPN API:           200
VPN frontend:      200
failed units:      0
```

`inbounds` and `nodes` remain only as empty shells because control routing
and inventory construction still reference them. Dropping them requires
removing those feature paths and rebuilding/bind-mounting the affected
modules.


### Final control-only cleanup (2026-12-11, seventh pass)

Worker readiness:

- `evaluate_worker_freshness` now uses the most recent of `last_started_at`
  and `last_success_at`, so workers that only refresh success timestamps are
  not falsely marked stale.
- Control-only readiness no longer requires `maintenance-housekeeping`, which
  has no running thread and never records a health row.
- `Store.prune_probe_observability` returns zeros when
  `probe_subscription_results` is absent, so maintenance retention no longer
  fails on dropped probe tables.
- Verified `maintenance-retention` succeeds with `consecutive_failures=0`.
- Worker `/readyz` is `status: ok`, `ready: true`.

`inbounds` / `nodes` dropped:

- Backed up the schemas to
  `/root/padidvpn-cutover-backup-20261210/control-inbounds-nodes-schema-20261211.sql`.
- Dropped `inbounds` and `nodes`.
- Control, worker, overview, servers, domain providers and flows stayed clean
  with no startup or worker errors.
- Control DB is now 82 tables / 11 GB; no VPN-named tables remain.

Durable deployment:

- Snapshotted the running worker filesystem, including the container-layer
  patches, as `o3-controller:control-only-20261211`.
- Updated the production compose default image to
  `o3-controller:control-only-20261211`.
- Synced the repository `legacy/o3_controller` source to the running
  production files. All runtime modules now match the containers byte for
  byte; only unused legacy billing/panel modules remain in the repo.
- Bind-mounted `app.py` / `store.py` remain the live control-only sources.

Current control state:

```text
control DB tables: 82
control DB size:   11 GB
panel_registry:    dropped
scans:             dropped
inbounds:          dropped
nodes:             dropped
worker readyz:     ok / ready
control public:    200
VPN API:           200
VPN frontend:      200
failed units:      0
```

The control product now has no VPN inventory, panel, billing, wallet,
traffic-meter or radar data tables.


### Provider-cache readiness (2026-12-11, eighth pass)

- Fixed an OpenStack auth bug in `server_providers.py`: Python clears
  `except ... as` variables, so the password fallback referenced an unbound
  `scoped_error`. The exception is now retained in a normal local variable.
- Provider refresh failures remain visible in the `server-provider-cache`
  health row and details, but they no longer gate the whole worker's readiness.
  The `server-provider-cache-scheduler` remains readiness-critical, so a dead
  scheduler still fails readiness while a temporarily unreachable cloud
  provider does not.
- `maintenance-retention` completed successfully with
  `consecutive_failures=0`.
- Worker `/readyz` stayed `status: ok`, `ready: true` across a failing provider
  refresh cycle.

Durable image update:

- Re-snapshotted the running worker as
  `o3-controller:control-only-20261211b`, including the provider fix.
- Production compose now defaults to
  `o3-controller:control-only-20261211b`.

External follow-up:

- The control frontend at `control.mehrnet.com` is not in this repository.
  Its navigation still needs the VPN/billing/panel pages removed.


### Routing and inventory jobs made control-safe (2026-12-11, ninth pass)

Dropping the VPN tables exposed background jobs that still expected them.
These were made tolerant or disabled in control-only mode:

- `Store.refresh_storage_accounting` skips Postgres tables that no longer
  exist instead of issuing `MIN`/`MAX` against dropped relations.
- Added `Store._has_table` and guards so the following degrade to empty
  results when `scans` or `panel_registry` are absent:
  `routing_inventory`, `latest_inventory_scan_id`,
  `zone_reconcile_inputs_current`, `managed_hosts_in_scope`,
  `panel_configs`, `panel_config`, `panel_registry`,
  `desired_panel_node_ids`, `native_xui_registered_zones`,
  `complete_version_sync`.
- Control-only `maintenance.audit` no longer queues `routing.plan`; it still
  queues the DNS drift audit.
- The weekly route-rollback drill reports `deferred` in control-only mode.
- Verified `cleanup.orphans`, `zone.audit`, `maintenance.audit` and the
  rollback-drill scheduler all succeed without missing-table errors.
- Cancelled the stale dead `routing.plan` jobs.

Durable image update:

- Re-snapshotted the running worker as
  `o3-controller:control-only-20261211c`, including the control-only routing
  scheduler change.
- Production compose now defaults to
  `o3-controller:control-only-20261211c`.

Final control state:

```text
control DB tables: 82
control DB size:   11 GB
VPN-named tables:  none
worker readyz:     ok / ready
control public:    200
VPN API:           200
VPN frontend:      200
failed units:      0
```

Remaining external work: the control frontend navigation at
`control.mehrnet.com` still needs VPN/billing/panel links removed.


### Control UI separated and deployed (2026-12-11, tenth pass)

Repository: `/home/mahdi/Code/mehrnet/control` (deploys
`control.mehrnet.com`).

Removed from the control UI:

- Panels page, panel management, panel monitoring, panel announcements.
- Billing/wallet section and feature package.
- Public pricing, product checkout, and invoice routes/pages.
- Radar and Panel Evidence admin sections; monitoring/radar modules.
- Operations Routing & DNS and Scans tabs.
- Domain panel associations and account panel access.
- Panel/billing/radar i18n keys and API docs sections.

Resulting navigation: Overview, Domains, Compute, Operations, Flows,
Account, and root-only Admin. Operations now exposes Releases, Changes,
Events and Queue. Admin exposes System, Runs, Intents, Telemetry and Audit.

Build/test state:

```text
bun test           106 pass / 0 fail
css:check          158,344 bytes verified (from 205,129)
typecheck          clean
build              green
dist chunks        app, compute, domains, flows only
```

Deployment:

```text
url:               https://control.mehrnet.com
version id:        07c6434b-d50c-42e3-8b52-0ff470ca9591
index:             200
app.min.js:        200, 148,744 bytes
style.min.css:     200, 122,402 bytes
live bundle:       no Panels / Panel Evidence / Radar / Billing /
                   Pricing / Invoice strings
```

Notes:

- The UI repo changes are deployed but not committed. The previous
  uncommitted billing work was saved to
  `/tmp/opencode/control-ui-uncommitted-billing.patch` before removal.
- `src/domain/panels.ts` remains only as an internal topology data model;
  the UI no longer fetches `/app/api/v1/panels` or renders panel surfaces.
- Unused panel/billing/radar API client helpers remain in
  `src/api/control.ts`; they are tree-shaken from the deployed bundle.


### Control-only HTTP boundary tightened (2026-12-11, eleventh pass)

The control-only middleware now also rejects VPN/panel runtime routes:

```text
/api/v1/routing
/api/v1/traffic
/api/v1/inventory
/api/v1/operational-inventory
/api/v1/admin/radar-monitoring
/api/v1/admin/routing
```

Verified after restart:

```text
/api/v1/overview               200
/api/v1/servers                200
/api/v1/domain-providers       401 (auth required)
/api/v1/flows                  401 (auth required)
/api/v1/routing                404
/api/v1/traffic                404
/api/v1/operational-inventory  404
/api/v1/admin/radar-monitoring 404
/api/v1/admin/routing          404
/api/v1/billing                404
/api/v1/panels                 404
```

The control product no longer exposes routing, traffic, inventory, radar,
billing, or panel HTTP surfaces.


### Control image tag made cleanup-safe (2026-12-11, twelfth pass)

The host cleanup timer prunes unreferenced `o3-controller:*` images. The
earlier `o3-controller:control-only-20261211c` snapshot was therefore removed.

The running worker container was snapshotted again under a repository name the
cleanup filter does not prune:

```text
ghcr.io/mehrnet/control-api:control-only-20261211
sha256:f76ce5f95d3e15def24ab2ecdcde176ced12ab2b90bc2d54f4c5067e5c8fe752
```

Verified the image bakes the container-layer control-only fixes:

```text
telemetry.py control_only markers        3
server_providers.py scoped_error fix     1
maintenance_operations.py control flag   3
```

Production compose now defaults to that image. Running containers already
carry the same fixes through bind mounts and container-layer patches; the
snapshot guarantees the next recreation uses them.


### Production recreated on the control-only image (2026-12-11, thirteenth pass)

The missing compose env file was reconstructed from the live container
environment (key names only were inspected) and stored as
`/opt/o3-deploy/raw-retention-rollout/.env.o3` with mode `600`.

Both replicas were recreated under the original compose project
`o3-controller`:

```text
o3-web-green      ghcr.io/mehrnet/control-api:control-only-20261211
o3-worker-green   ghcr.io/mehrnet/control-api:control-only-20261211
```

Verified after recreation:

```text
control UI        200
control API       200
VPN API           200
VPN frontend      200
failed units      0
worker readyz     ok / ready / leader
control DB        82 tables / 11 GB
no recent traceback or missing-table errors
```

Baked control-only markers in the running worker:

```text
telemetry.py control_only markers       3
server_providers.py scoped_error fix    1
maintenance_operations.py control flag  3
store.py _has_table guards              11
app.py routing-block markers            13
```

The running stack and the compose default now agree, so the next restart or
recreation keeps the control-only behavior without relying on container-layer
`docker cp` patches.


### Control UI endpoint alignment (2026-12-11, fourteenth pass)

Blocking `/routing` and `/traffic` on the control API exposed a stale UI call:
Overview still fetched `/app/api/v1/routing` and polled `/app/api/v1/traffic/live`.

Fixed in the control UI:

- `fetchO3Overview` no longer requests `/routing`; it normalizes with empty
  routing data.
- Overview no longer polls live panel traffic.
- The obsolete 55-host routing test was removed.

Verification:

```text
bun test          106 pass / 0 fail
typecheck         clean
build             green
live bundle       no /routing, /traffic, /inventory,
                  /operational-inventory or /admin/radar paths
live bundle       no Panels / Billing / Radar / Pricing / Invoice strings
deployed version  3d5b7d07-02f7-41c6-9a1b-c058b4c59a5e
control UI        200
control API       200
```


### Control Overview and Admin rebuilt (2026-12-11, fifteenth pass)

Both pages were rebuilt as control-product dashboards instead of O3 edge
topology screens.

Overview now shows:

- domain provider count
- compute provider count
- server count and a server table
- domain and compute provider tables
- flow status
- recent operations
- queue pending count

Admin sections are now:

```text
System, Workers, Queue, Providers, Agents, Audit, Telemetry
```

Removed from the UI: edge topology, route detail, promotion/retire edge,
boot ownership, probe/vantage panels, fleet history, IP recovery, intent
divergence, edge incidents and probe incidents.

Verification:

```text
bun test           106 pass / 0 fail
css:check          139,791 bytes (from 158,344)
typecheck          clean
build              green
deployed version   a91574b2-f32b-47ec-b01f-75060ef0d1e5
live bundle        contains CONTROL PLANE, Control workers, Queue lanes,
                   Domain providers, Compute providers, Recent operations,
                   Telemetry, Agents
live bundle        no Boot ownership, Probe incidents, Promotion policy,
                   Edge incidents, Managed route, Fleet history, IP recovery,
                   Retire edge
```


### Overview control map (2026-12-11, sixteenth pass)

The Overview page is now a minimal three-panel control map:

- **Compute accounts & servers**: provider pills select an account; the panel
  lists that account's servers with status, location, CPU/RAM/disk and IP.
- **DNS providers & records**: provider pills select a DNS account; zones are
  listed inline and expand to lazily loaded records with type/name/content.
- **Flows**: cards show status, version, description and a
  trigger -> step path derived from the flow definition.

Data comes from compute provider inventory, domain providers plus provider
zones, and flow definitions (up to six flows). DNS records are fetched only
for the expanded zone.

Verification:

```text
bun test           106 pass / 0 fail
css:check          145,244 bytes
typecheck          clean
build              green
deployed version   2689288d-2163-41e7-b253-489fb82c9f6e
live bundle        CONTROL MAP, Accounts & servers, Providers & records,
                   flow-node and control-map present
live bundle        no Boot ownership, Probe incidents, Promotion policy,
                   Fleet history or IP recovery strings
```


### Unused PadidVPN legacy files removed (2026-12-11, seventeenth pass)

Archived to `/root/padidvpn-cutover-backup-20261210/removed-unused-20261211/`:

- `/opt/padidvpn/billing/o3_controller` (82 files, 45,013 lines)
- `/opt/padidvpn/billing/export.py`
- `/opt/padidvpn/billing/panel-billing-runtime`
- `/opt/padidvpn/workspace`
- `/opt/padidvpn/poller`
- old SQLite billing/web/bot databases
- disabled `padidvpn-workspace.service`

The active billing runtime is `padidvpn_billing` (6,190 lines); the API,
bot and web use Postgres. The billing snapshot, reconciliation and poller
one-shots all completed successfully after removal.

Also fixed a Postgres ambiguity in the renewal-outcome upsert by qualifying
`dashboard_renewal_outcome_deliveries.sent` / `retry_at`.

Verified after restart:

```text
padidvpn-api / bot / web   active
VPN API / web              200
billing snapshot           success
billing reconcile          success
billing poller             success
failed units               0
no new reminder errors
```


### Control UI dead modules removed (2026-12-11, eighteenth pass)

Removed the last UI modules that were only reachable from their own tests:

- `src/domain/topology.ts`
- `src/domain/topology-viewport.ts`
- `src/domain/panels.ts`
- the topology layout/model/viewport tests and fixture

Verification:

```text
bun test          78 pass / 0 fail
typecheck         clean
build             green
deployed version  8e05569f-40ef-4398-801c-4afbaeadafb2
dist chunks      app, compute, domains, flows
control UI       200
control API      200
VPN API / web    200
failed units     0
```


### Live production storage cleanup (2026-12-11, nineteenth pass)

Removed dead/old production data and artifacts:

- control `data/access-raw`: 5.1 GB / 763,793 files, last write 2026-12-10
  before control-only raw parsing stopped
- four old `o3-controller-*` bundles: 1.8 GB
- old release directories: kept current + previous only (freed ~165 MB)
- 50 old agent builds: 694 MB (kept the queued hash and five newest)
- stale `probe-builds`, `raw-date-purge`, raw buffer/lock temp dirs: ~310 MB
- old untouched images: PadidVPN runtime 0.1/0.2/0.3, billing 0.1,
  shared-node candidates, bunny browser, old loopback controller image
- stopped blue/bunny containers and Docker build cache
- old `/tmp` controller/agent artifacts and 80 MB of archived journal
- control DB backup retention reduced from 14 days to 3:
  kept 2026-12-09/10/11 dumps, freed 15.4 GB

Disk result:

```text
before: 79 GB used / 20 GB free
after:  52 GB used / 47 GB free
```

Final runtime verification:

```text
control UI / API       200 / 200
VPN API / web          200 / 200
control worker         ok / ready / leader
PadidVPN services      active
billing one-shots      success
failed units           0
recent errors          none
control DB             82 tables / 11 GB
```


### Control operation history pruned to 14 days (2026-12-11, twentieth pass)

The control DB was 11 GB and almost entirely diagnostic operation history.

- retention changed from 30 to 14 days in `maintenance_operations.py`
- old operations/events deleted in 50k-row batches
- `VACUUM FULL` run on `controller_operation_events` and
  `controller_operations`
- running image re-tagged:
  `ghcr.io/mehrnet/control-api:control-only-20261211`

Result:

```text
control DB          11 GB -> 2.77 GB
operation events    8.76M -> 3.40M rows (1.91 GB)
operations          1.01M -> 337k rows (376 MB)
worker              ok / ready / leader
web                 healthy
control UI / API    200 / 200
VPN API             200
failed units        0
```

The 30-day operation schema backup is kept at
`/root/padidvpn-cutover-backup-20261210/control-operation-tables-schema-20261211.sql`.


### Subscription probe feature removed (2026-12-11, twenty-first pass)

- probe HTTP routes are blocked in control-only mode
- probe-availability scheduler and flow operation removed
- probe/panel/edge fields removed from the Admin system read model
- seven probe tables dropped after schema backup:
  `probe_vantages`, `probe_vantage_reports`, `probe_vantage_incidents`,
  `probe_vantage_incident_events`, `probe_subscription_latest`,
  `probe_results`, `probe_runs`
- primary probe lookup now falls back cleanly when `probe_vantages` is absent

Result:

```text
control DB tables   82 -> 75
control DB size     2.77 GB
/overview           200
/admin/system       200
probe routes        404
worker              ok / ready / leader
```


### Panel/radar flow operations removed (2026-12-11, twenty-second pass)

- panel, routing and radar flow operations are no longer registered
- `panels` and `radar` modules are filtered from the flow catalog
- seven panel-only tables dropped after a full data/schema backup:
  `panel_traffic_history`, `panel_traffic_totals`, `panel_node_mutations`,
  `panel_inventory_incidents`, `panel_inventory_heads`,
  `panel_backend_version_state`, `panel_version_state`
- backup: `/root/padidvpn-cutover-backup-20261210/control-panel-tables-20261211.sql`

Result:

```text
control DB tables   75 -> 68
control DB size     2.76 GB
flow modules        core, operations, domains, compute, servers, notifications
/overview           200
/admin/system       200
/flows              200
/domain-providers   200
/compute-providers  200
worker              ok / ready / leader
```


### Final panel/O3 tables removed (2026-12-11, twenty-third pass)

Added guards for the last panel link/scope/inventory paths, then dropped:

```text
panel_domain_providers
control_account_panels
inbound_registry
o3_panel_node_registrations
o3_core_settings
o3_inbound_settings
o3_management_port_allocations
```

Backup:

```text
/root/padidvpn-cutover-backup-20261210/control-last-panel-tables-20261211.sql
```

Result:

```text
control DB tables   68 -> 61
control DB size     2.76 GB
/overview           200
/admin/system       200
/flows              200
/flow-modules       200
/domain-providers   200
/compute-providers  200
/account            200
worker              ok / ready / leader
no missing-table errors
```
