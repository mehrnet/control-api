# PadidVPN billing product

PadidVPN is the customer-facing VPN and billing product. It is deployed and
operated independently from the control product.

## Ownership

PadidVPN owns:

- customer accounts and Telegram identities
- panel registry and tenant panel links
- shared-node usage polling and billing ledgers
- wallets, balances, invoices, payments and gateway callbacks
- renewal and reminder logic
- the customer web app and Telegram bots

It does not manage servers, domains, DNS, compute accounts or operator
infrastructure.

## Live layout (2026-12-10)

Everything PadidVPN runs lives under PadidVPN-owned paths. No path below is
shared with the control product.

```text
/opt/padidvpn/
  api/padidvpn_web/   billing API (web frontend boundary)
  billing/            billing package image (padidvpn_billing)
  bin/                publish.py, reconcile.py wrappers
  bot/                Telegram bot modules
  config/             o3.yaml
  emojipacker/        emoji packer source + compose
  ipc/                wallet bridge socket
  poller/             shared-node poller image (src/padidvpn + Dockerfile)
  renderer/           summary renderer source + compose
  telegram-api/       local Telegram Bot API compose
  web/                Node web API + compose

/etc/padidvpn/
  app.env             billing runtime environment
  bot.env             main bot environment
  bot-secondary.env   second bot identity
  bot-secondary.token
  emojipacker.env     bot-side emoji client environment
  emojipacker-server.env
  poller.env          shared-node poller database + targets
  postgres.env        dedicated database credentials
  targets.json        shared-node stats endpoints
  tokens/             per-node stats tokens
  web.env             web API environment
  telegram-api.env
  secrets/            gateway/webhook keys, VPN credential export

/var/lib/padidvpn/
  bot/                owner-stats.json, images (legacy bot.sqlite3 backup)
  billing/            runtime state, snapshot cache (legacy billing-state.sqlite3 backup)
  web/                legacy accounts.sqlite3 backup
  telegram-api/       local Bot API data
  postgres/           dedicated PostgreSQL data directory
  backup/             rollback dumps
```

## Billing-only package

`billing/padidvpn_billing/` replaces the vendored controller package. It is
about 6.2k lines and contains only:

- customer balances, FX, packages, tariffs
- wallet actions and gateway top-ups
- usage reconciliation and the snapshot exporter
- panel client/config/contract helpers
- PostgreSQL compatibility helpers
- a minimal store with the reads those modules use

It does not import `o3_controller`, `control_api`, fleet, DNS, routing, agent,
access-log or Telegram transport modules.

## Billing API

`api/padidvpn_web/` is the web-facing billing API. It listens on
`/run/padidvpn/workspace.sock` and serves the customer overview, panels, wallet,
transactions, transfers, gateway checkout, invoices and reminder rules.

It owns billing/reminder state and does not import the Telegram transport or
read the bot transport database.

## Services

| Unit | Responsibility |
|---|---|
| `padidvpn-postgres.service` | dedicated PostgreSQL 17 on `127.0.0.1:5433` |
| `padidvpn-billing.timer` | poll all shared-node stats endpoints every 60s |
| `padidvpn-billing-reconcile.timer` | bill customer checkpoints every 60s |
| `padidvpn-billing-snapshot.timer` | publish `owner-stats.json` every 30s |
| `padidvpn-wallet-bridge.service` | wallet/payment IPC over a Unix socket |
| `padidvpn-gateway-settlement.timer` | settle confirmed gateway payments every 30s |
| `padidvpn-api.service` | web billing API on `/run/padidvpn/workspace.sock` |
| `padidvpn-bot.service` | main Telegram bot |
| `padidvpn-bot-secondary.service` | second Telegram identity |
| `padidvpn-web.service` | Node web API on `127.0.0.1:4176` |
| `padidvpn-telegram-api.service` | local Telegram Bot API on `127.0.0.1:48801` |
| `padidvpn-renderer.service` | PNG summary renderer on `127.0.0.1:48902` |
| `padidvpn-emojipacker.service` | emoji packer on `127.0.0.1:48905` |

Images:

- `padidvpn-billing:0.2` — shared-node poller
- `padidvpn-runtime:0.4` — billing package, snapshot, reconciliation, wallet bridge
- `padidvpn-summary-renderer:1.0.5`
- `padidvpn-emojipacker:latest`
- `node:24-bookworm-slim` — web API
- `aiogram/telegram-bot-api` — local Bot API
- `postgres:17-bookworm` — dedicated database

## Data flow

```text
shared-node /v1/node/stats
        ↓ every 60s
padidvpn-billing poller
        ↓
padidvpn-postgres (127.0.0.1:5433)
        ↓ every 60s
customer reconciliation
        ↓
wallets / checkpoints / invoices
        ↓ every 30s
owner-stats.json
        ↓
Telegram bots

web → /run/padidvpn/workspace.sock → padidvpn-api
       → billing state + wallets
       → /opt/padidvpn/ipc/wallet.sock → padidvpn-wallet-bridge
web → padidvpn_web postgres
```

## Database layout

One PostgreSQL server (`padidvpn-postgres`) hosts three logical databases:

| Database | Contents |
|---|---|
| `padidvpn` | customers, wallets, ledger, usage, invoices, links, reminders, renewals |
| `padidvpn_bot` | Telegram users, updates, messages, view state, panel assignments |
| `padidvpn_web` | accounts, sessions, Telegram links |

The bot, billing API, and web API are the only writers. SQLite is no longer
used at runtime. The previous `billing-state.sqlite3`, `bot.sqlite3`, and
`accounts.sqlite3` are kept only as rollback backups.

Python services run from `/opt/padidvpn/venv` (system packages plus
`psycopg`/`psycopg-pool`). The Node web API uses `pg`.

## Edge routing

`vpn-api.padid.net` is a Cloudflare Worker. It forwards `/api/*` and `/hooks/*`
to `https://origin-vpn-api.padid.net`, a PadidVPN-owned origin with an A record
to `85.17.146.101` and a Let's Encrypt certificate on Caddy.

- Origin gate: `X-Padid-VPN-Origin-Key` from
  `/etc/padidvpn/secrets/origin-key`; requests without it get 404.
- `/api/*` → `127.0.0.1:4176` (Node web API).
- `/hooks/mehrgateway/panelowners` and `/hooks/autobank/panelowners/*` →
  `127.0.0.1:48903` (bot gateway webhook).
- No control domain appears in the Worker or origin.
- The old `http://85-17-146-101.sslip.io` / IP HTTP site is retained only as a
  rollback fallback.

## Control product boundary

The control app now runs with a control-only surface by default:

- `/api/v1/billing`, `/api/v1/panels`, `/api/v1/admin/panels`,
  `/api/v1/admin/shared-panels`, `/public/plans`, `/public/panels` and the
  access-log routes return 404.
- Domains, compute providers, servers, hosts, flows and overview remain served.
- `O3_LEGACY_PRODUCT_SURFACE=1` restores the old surface temporarily.
- `customer_*` and `shared_o3_*` tables were removed from the control database.

## Independence checks

- The legacy controller (`o3-web-green`, `o3-worker-green`) can be stopped
  completely while every PadidVPN service, timer and database keeps running.
- PadidVPN containers do not mount controller directories.
- PadidVPN code does not import from `/opt/o3-controller` or `/usr/local/libexec`.
- The old `padidvpn` database was removed from the control PostgreSQL server.
- Controller billing timers are disabled.
- The control database no longer holds billing or customer tables.

## Deploy assets

`deploy/systemd/`, `deploy/compose/` and the `*.env.example` files mirror the
production units and container definitions. Secrets are not tracked.

## Remaining control-only work

The control app still carries VPN panel/data-plane tables and worker threads
(`panel_registry`, scans, telemetry, access archive). They are no longer exposed
through the control API, but removing the tables requires removing panel
connections from the flow UI and the panel scanner threads. That is the final
control-only UI/API cleanup.
