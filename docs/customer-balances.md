# Customer balances in the current controller

Billing customers are distinct from VPN subscribers and from login credentials.
One customer owns one or more panels; each panel has exactly one billing owner.
A customer can optionally link an existing scoped MehrControl login. Its grants
must cover every linked panel. AEX can therefore share one wallet across AEX and
Aedark-tun; Fardad can share one across Fardad and Premium.

Root manages customers and their balances from Account. Scoped users can read
only their linked wallet, ledger, and panel usage. They cannot change money.

## Accounting

The wallet starts at zero in USD. All values use signed integer millionths;
HTTP money values are decimal strings with six decimal places. No floating-point
money calculations occur. There are no assumed opening balances or prices.

Every adjustment has a required reason, actor, timestamp, and client-generated
idempotency key. Retrying the same key and payload returns the existing entry;
changing the payload with the same key is rejected. PostgreSQL row locks and
SQLite immediate transactions serialize updates. Ledger insertion and wallet
updates commit together.

- `credit`: manual cash top-up.
- `debit`: manual cash removal/correction; cash may become negative.
- `bonus_credit`: add promotional credit.
- `bonus_debit`: remove available promotional credit; bonus cannot be negative.
- `charge`: consume bonus first, then cash, including negative cash if needed.

Cash below zero means `in-debt`; otherwise status is `green`. This status does
not suspend servers, subscriptions, or panel clients. No payment gateway, automatic deposit bonus, or bonus expiry is enabled.
The recorded-usage reconciliation policy below enables the operator-authorized
USD 1.25/TB rate; missing usage is never inferred. Manual charges can optionally name one of the
customer's panels. Do not mix currencies within a wallet.

The wallet ledger is the accounting audit trail. Corrections are new entries;
existing entries are not edited or deleted. The API returns the latest 100
transactions and explicitly identifies that limit.

## Usage evidence

Hour/day/week/30-day-month charts aggregate the existing `traffic_meter_5m`
edge-accounted deltas only, with 5-minute/hour/6-hour display buckets. They do not
sum raw data and rollups together and never add overlapping panel-node counter
snapshots. Per-panel lifetime totals use `panel_traffic_totals` and expose their
last sample timestamps. There is no new polling of external panels on dashboard
requests.

Coverage is explicitly incomplete: the current CDN listeners are not all
represented by these edge meters, the hourly panel-counter audit is not a
billing reconciliation, and that audit's Kovira `/api/nodes` request fails.
These graphs are recorded usage, not proof of total billable CDN consumption.
Automatic usage charges apply only to retained canonical edge totals and
audited nonoverlapping pre-metering history. Coverage warnings remain visible
until authoritative CDN metering is complete.

## API

- `GET /app/api/v1/billing`: own wallet and recent ledger.
- `GET /app/api/v1/billing?account_id=...`: root inspection of a customer.
- `GET /app/api/v1/admin/billing`: root customer/wallet overview.
- `POST /app/api/v1/admin/billing/customers`: root customer assignment.
  Body: `account_id`, `name`, `panel_ids`, optional `login_account_id`.
- `POST /app/api/v1/admin/billing/{account_id}/adjustments`: root adjustment.
  Body: `kind`, positive decimal-string `amount`, `reason`, `idempotency_key`,
  optional `panel_id`.
- `GET /app/api/v1/billing/usage?range=hour|day|week|month`: scoped usage.
  Root may select `account_id`; `panel_id` must belong to that customer.

Responses have `Cache-Control: no-store, private`. Non-root cross-customer
requests and every non-root adjustment are rejected. Authentication uses the
existing bearer/session middleware. No new credentials are created.

## Recorded-usage reconciliation

The `customer-usage-reconciliation` worker runs each minute from a host systemd
timer against the active deployment container. Each panel's canonical cumulative
RX+TX bytes is charged independently at USD 1.25 / 1,000,000,000,000 bytes.
The first run includes all retained `panel_traffic_totals` history, without
resetting traffic counters. Future runs charge only the difference from the
panel's previous cumulative monetary checkpoint. Multiplication uses integers;
sub-microdollar remainder carries forward through cumulative calculation.

Wallet, ledger, and panel checkpoint writes share one database transaction.
Concurrent cycles serialize with PostgreSQL advisory/row locks or SQLite's
immediate writer lock. Retry keys include the panel and old/new cumulative
monetary checkpoints. Decreasing source counters and charged-panel ownership
changes are rejected instead of creating automatic refunds or transferring debt.
The worker never changes VPN client quotas, credentials, containers, or services.

These are provisional recorded-usage charges: incomplete CDN metering remains
visible, and hourly panel-counter snapshots are never summed into these totals.
A later validated gap recovery can increase canonical totals once, which this
reconciler then bills once. Never replace canonical lifetime totals with raw
panel counters whose time windows overlap.

## Payments versus dated opening snapshots

A paid traffic settlement plus later cash/bonus top-ups does not waive usage
before the top-up date. Only an explicitly confirmed opening balance authorizes
an opening-baseline correction. Preserve all recorded lifetime charges when
importing payments. `correct_customer_opening_import.py` appends an idempotent
reversal of a mistaken baseline credit/debit; it never deletes usage, payments,
bonus allocations, or the original import evidence.

## Account-card snapshot consistency

Account cards use `wallet.panels[].billed_bytes`, `charged`, and `reconciled_at`
from `customer_usage_checkpoints`. The wallet balance and all panel checkpoints
are read in one SQL statement (one PostgreSQL MVCC snapshot). Fresh telemetry
cannot advance a card's usage before the corresponding charge commits. Panels
without a checkpoint display "Not reconciled yet", never an invented zero.

The root customer list and `GET /billing?summary=true` avoid ledger-history and
charge aggregation. One response supplies the whole card; there is no per-card
live usage polling. The UI refreshes this compiled snapshot every minute.
Panel overview/monitoring pages retain their independent live measurements.
