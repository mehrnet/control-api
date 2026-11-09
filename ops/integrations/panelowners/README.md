# PanelOwners customer dashboard

Read-only O³ usage and wallet reporting for @PanelOwnersBot. Production runs on
195.234.126.201 under `panel-telegram-bot.service`. No panel restarts, mutations,
subscriber lookup or financial adjustments are exposed by the new dispatcher.

## Data and authorization

`export.py` executes inside the active controller web container. `publish.py`
resolves the blue/green slot each time and pushes a bounded JSON snapshot every
30 seconds. An SSH key restricted to `receive.py` cannot run arbitrary commands,
forward ports or open a shell. Host verification uses a pinned known-host file.
The receiver atomically replaces a mode-0600 snapshot. No root API bearer token,
panel password or bot token is copied into this repository.

`dashboard.py` reuses the existing deployed `panel_telegram_bot.py` webhook,
deduplication, sender locks and SQLite assignment transport. It replaces the
update dispatcher before startup; the old lookup handlers are unreachable.
This is an explicit dependency on that deployed transport, not a standalone bot.

Only private Telegram chats receive financial data. Existing `panel_assignments`
remain authoritative. Customers are discovered from controller billing profiles;
there is no hard-coded customer mapping. Seeing one panel does not grant access
to sibling panels or their shared wallet. Wallet access requires all assigned
customer panels (or the configured bot owner). No new customer users are granted
automatically. The bot owner receives all billing panels during existing seeding.

`/start`, `/stats`, `/balance`, `/panels`, `/help` expose the dashboard. The owner
also has `/assign TELEGRAM_ID PANEL_ID`, `/unassign TELEGRAM_ID PANEL_ID`, and
`/assignments`. Help lists available panel IDs. Old reply keyboards are removed
on `/start`; new navigation uses inline buttons.

## Accounting semantics

- Total recorded traffic is canonical RX+TX plus nonoverlapping retained imports.
- Billed bytes/cost and balances come from reconciled wallet checkpoints.
- Live RX/TX uses only fresh `edge_accounted` samples, avoiding relay duplication.
- Missing/stale speed is unknown, never an invented zero. Snapshots older than
  three minutes are refused. Rates use decimal Mbps; quota uses decimal TB.
- Net recorded cash credits include manual/historical corrections and reversals;
  they are explicitly **not receipts or verified deposits**. Negative debt and
  remaining bonus are displayed separately. Equivalent traffic uses $1.25/TB.
- Metering coverage is incomplete and the UI says so. Unknown consumption is
  never estimated or charged by this integration. No reconciliation is triggered.

## Deployment and rollback

Controller: install export.py/publish.py at `/opt/o3-controller/panelowners/`,
service/timer at `/etc/systemd/system/`, and enable `panelowners-stats.timer`.
Provision `/root/.ssh/panelowners-stats` and pinned
`/root/.ssh/panelowners-known-host`. On the master, install receive.py as
`/usr/local/libexec/panelowners_receive.py`; authorize the publisher public key
with `restrict,command="/usr/bin/python3 /usr/local/libexec/panelowners_receive.py"`.
Install dashboard.py as `/usr/local/libexec/panelowners_dashboard.py` and the
service drop-in dashboard.conf. Existing environment files retain secrets.

Rollback: remove only the dashboard.conf drop-in, daemon-reload and restart
panel-telegram-bot. Its original transport/source and assignment database remain
in place. Disable `panelowners-stats.timer` if the snapshot integration is retired;
remove its restricted public key from the master's authorized_keys.

Check timer/service state, snapshot age, and Telegram getWebhookInfo. No broadcast
is sent by deployment. Tests: `python3 -m unittest discover -s
ops/integrations/panelowners -p 'test_*.py'` (seven authorization/format tests).

## Controller-hosted deployment (supersedes shared-master instructions)

Since 2026-11-09 the active bot runs on the O³ controller host (85.17.146.101),
under `panelowners-bot.service`. It uses public Telegram HTTPS long polling via
`polling.py`; no webhook, forwarded port, shared-master process or local Bot API
container is required. The old shared-master service is disabled, and its Bot API
container is stopped with restart disabled. The old files/database remain for
rollback only. Do not start both bot services at once.

Install polling.py as `/usr/local/libexec/panelowners_polling.py`, dashboard.py
as `/usr/local/libexec/dashboard.py`, and retain the legacy transport helper at
`/usr/local/libexec/panel_telegram_bot.py`. Dashboard import explicitly removes
the retired eager panel-database initializer: the bot has no panel DB passwords.
Its only environment file is `/etc/panelowners-bot.env` (0600), containing the bot
token and owner/admin IDs. No OpenWrt/Telegram proxy is inherited.

`publish.py` now writes the validated snapshot atomically to local
`/var/lib/panel-telegram-bot/owner-stats.json`, still every 30 seconds. No SSH
publisher key or receiver authorization is required. The SQLite permissions/state
DB is migrated using SQLite backup after stopping the source process. Telegram's
old webhook is removed without dropping queued updates, then the old local API
is logged out before public API polling starts. Poll offsets are persisted only
after successful dispatch. Existing five client scopes and root access survive.

Rollback: stop the controller bot first, restore the old publisher if required,
and explicitly reconfigure Telegram delivery before enabling the old service.
The old bot is deliberately not enabled automatically by rollback of API images.

## Local Bot API delivery (supersedes public polling)

The controller now runs the pinned `compose.yml` image as
`panelowners-telegram-api`. Copy it to `/opt/panelowners-telegram-api/compose.yml`
and provision its separate `api.env` privately (Telegram app ID/hash, local mode,
loopback 48801 listener). Its persistent state lives at
`/var/lib/panelowners-telegram-api`. Never commit that environment file.

`panelowners-bot.service` now runs `webhook.py` as
`/usr/local/libexec/panelowners_webhook.py`. Both outgoing API calls and webhook
registration use `http://127.0.0.1:48801`; updates arrive at
`http://127.0.0.1:48901/telegram/webhook` with a secret validated by the existing
webhook transport. No public HTTP port is required. Add a random
`PANEL_BOT_WEBHOOK_SECRET` to the bot's private environment. Start the local API
before the bot. Public Telegram API `logOut` is required when moving the session
back from cloud polling; preserve pending updates during migration.

The existing async webhook dispatcher permits concurrent users with bounded
worker pools, per-user serialization and durable update-ID deduplication.
`polling.py` is retained as an explicit rollback option, not an active service.

## Unified message navigation and expiry

`messages.py` maintains one editable dashboard per private chat. `/start`,
`/panels`, account buttons, refresh, help and admin responses use the same reply
path. `/start` no longer sends an extra welcome message. The My Panels button
renders the chooser even for a single account; account pages expose consistent
refresh/back controls. Repeated debt and equivalent-credit lines are removed.

Message IDs and original Telegram send timestamps are persisted in the existing
SQLite database (`dashboard_messages`). Before ten minutes, navigation edits the
latest message; edits never extend its original lifetime. At ten minutes the
message qualifies for deletion. A 30-second cleanup task deletes expired tracked
messages; the next interaction creates a replacement if needed. If a command
replaces an already-expired message, the new reply is sent successfully before
the expired one is removed. Clicking an older message adopts its actual original
send time and uses the newer dashboard if present. Only bot messages tracked or
adopted by this dispatcher are deleted, never user messages or arbitrary chat
history. Unmodified-message errors are treated as successful edits. Unexpected
Telegram errors do not silently create duplicate replies.

Install messages.py alongside dashboard.py; webhook.py owns cleanup task lifetime.
Per-user webhook serialization and existing permissions are preserved. Twelve
tests cover tenant isolation, rounding, command/button reuse, exact 600-second
expiry boundary, retained send timestamps and old-button behavior.

## Account home versus panel details

`views.py` now separates the shared-wallet homepage from panel-specific detail
pages. `/start`, `/balance`, `/stats`, `/panels`, and the Home button show wallet
cash/bonus and debt/credit status plus each visible panel's **reconciled** bytes
and charge. Multi-panel totals are shown only when every visible panel has a
billing checkpoint; missing data is not treated as zero. Partial-scope users
cannot see the shared balance or sibling panels.

Each panel has its own `panel:<immutable-panel-id>` callback. Panel buttons are
packed two per inline keyboard row, with a single final button for odd counts.
Opening a panel shows only that panel's total recorded traffic, billed usage,
cost, latest reconciliation and live RX/TX; account balances are never repeated
or presented as panel credit. Customer IDs are not selectable panel identities.
Old account buttons return the authorized homepage. Refresh stays on the current
panel; Home returns to the shared account summary. Message expiry/reuse remains
unchanged. Twenty tests cover permissions, independent panel navigation,
two-column rows, missing checkpoints and message lifetime.

## Command versus inline behavior clarification

The operator clarified that the ten-minute rule applies **only to inline button
requests**. Text commands, including `/start`, always send a new response even
when a recent dashboard exists. They do not edit/delete the earlier response.
Inline callbacks still edit the latest dashboard when its original send time is
under ten minutes; otherwise they send a replacement and remove expired tracked
bot messages. There is no autonomous deletion timer: old messages are eligible
for deletion only during inline navigation. This supersedes the earlier global
reuse/automatic-expiry behavior. Twenty-two tests include fresh-command replies
and preservation of older responses on command requests.

## Per-panel summary PNG export

Each authorized panel detail page includes `🖼 تصویر خلاصه` (`image:<panel-id>`).
The callback applies exactly the same panel ownership filter as the detail view
before loading the renderer. It sends a separate photo through the configured
**local** Bot API `sendPhoto`; the navigation message stays usable. Shared cash,
bonus and sibling-panel data are never included in the PNG.

`export.py` now supplies seven calendar days in Asia/Tehran from canonical
`traffic_meter_5m` rows with `edge_accounted=1`, grouped once per panel/time bucket
and then by day. Missing buckets are not invented: missing days show No data,
coverage gaps/current day are partial. Live rates still require fresh samples.
This read-only export never invokes billing reconciliation or modifies counters.

`summary.py` binds escaped panel data to `summary.html`, embeds the existing
Vazirmatn font, and calls the existing monitoring Chromium screenshot function
inside the active API slot. Output is 960×620 with total recorded TB, reconciled
TB/cost, seven daily bars in decimal GB and live RX/TX. Network requests are
blocked by the existing renderer. Expensive render calls share a lock, have a
35-second subprocess budget and a bounded 32-image private cache. An export
failure gives a retry button; it does not send stale or another panel's data.

Install summary.py and summary.html alongside dashboard.py at
`/usr/local/libexec/`. Copy the already-versioned `control/fonts/Vazirmatn.woff2`
to `/opt/o3-controller/panelowners/Vazirmatn.woff2` (no new font dependency).
Update the host exporter and refresh `panelowners-stats.service` before enabling
the button. Runtime requires the existing API image's Playwright/Chromium; no
full API redeployment is needed. Twenty-six tests cover image scope, escaping,
unknown data, multipart photo delivery, navigation and expiry.

## Native TypeScript renderer (supersedes HTML/Chromium path)

Image generation now calls a persistent controller-local TypeScript service at
`127.0.0.1:48902/render`. `summary.py` submits only the authorized panel's current
export data and validates the PNG signature/dimensions. It explicitly bypasses
inherited HTTP proxies and has a five-second request timeout. There is **no image
cache**: each export draws/encodes a fresh PNG with native Skia. The Python bot,
local Telegram Bot API, export schema and ownership checks remain unchanged.
The dormant HTML template was removed from active source.

See `ops/tools/panel-summary-renderer/README.md` for pinned dependencies, service,
contract, tests, deployment and measured no-cache performance. Production median
HTTP data-to-PNG was 103.88 ms (p95 132.92 ms) over 101 changing-input renders.

## Photo + caption navigation

Navigation now uses the operator-provided Telegram photos, not text messages:
`MAIN_PHOTO` for home/help/admin responses, `PANEL_PHOTO` for the immediate panel
view. Captions and the existing two-column inline keyboards remain attached.
Text commands still send a fresh `sendPhoto` response. Inline requests reuse the
current message with `editMessageMedia` before ten minutes, or send a replacement
and remove expired tracked messages after that age. Pre-migration text messages
are converted when supported; an unsupported edit falls back to a photo without
deleting a younger old message. Caption length is bounded to Telegram's UTF-16
limit; present production home/detail captions fit without truncation.

Opening or refreshing an authorized panel completes the placeholder transition
**before** scheduling image work. The existing native renderer draws fresh panel
statistics off-thread. A second `editMessageMedia` uploads only the generated
photo while preserving the exact caption and inline keyboard (included unchanged
in InputMediaPhoto because Telegram otherwise may clear them). No extra message
or separate caption edit is sent for this background replacement. The explicit
image-export button remains available for a standalone image.

`dashboard_view_state` persists a unique revision for each navigation result.
Delayed image work takes a per-chat edit lock, rechecks its revision and current
panel permissions, and discards stale results. Thus a slow panel render cannot
replace a newer home view, another selected panel or a newer `/start` message.
Queued work coalesces to the latest pending panel per chat. Render errors leave
the usable placeholder/caption/buttons in place. Background tasks are drained
on shutdown. The photo IDs were verified with the local Bot API getFile before
rollout. Thirty-one tests include media preservation, independent panel access,
rapid-navigation races, revoked permissions and command/inline age semantics.

## Separate caption/media requests; no panel placeholder

The operator removed the panel-loading photo. The main-menu photo remains the
initial image for new photo responses. On inline navigation, persistent
`photo_key` state distinguishes the main-menu image from a generated panel image.
When the main-menu image is already shown, only `editMessageCaption` is called;
no media edit/re-upload is requested. Returning from a panel sends separate
caption/button and main-image edits concurrently, then remembers the displayed
main image after success.

Opening/refreshing a panel preserves the existing image while immediately
starting `editMessageCaption`. Fresh native rendering and `editMessageMedia`
upload execute concurrently with that caption request, without waiting for its
network response. The media request repeats the same caption and keyboard,
so either completion order is safe. No placeholder photo is sent. A per-chat
lock spans both requests, preventing a later navigation from overtaking an
in-flight edit; the former background render queue is removed. Current
permissions are checked again before delivering the panel image. A render
failure leaves the existing image with the newly requested caption/buttons.

The SQLite migration adds `photo_key` without replacing permissions or history.
Old pre-migration views have unknown media identity and may require one media
refresh before same-image suppression applies. Commands still send new photos;
the ten-minute replacement rule remains inline-only. Thirty-three tests cover
same-image suppression, separate concurrent requests, preserved captions,
navigation ordering, failed renders, revoked permissions and message lifetime.

## Compact Persian captions

Panel captions now follow the operator format: ticket/name, one usage/cost line,
then received/sent speed on separate lines (`📥`/`📤`, decimal Mbit/s). Usage is
paired with its reconciled billed cost, avoiding live-byte/billed-dollar mismatch.
Stale live samples display `نامشخص`, never zero. No rate or repeated billing
metadata is shown in panel captions; generated PNG content is unchanged.

The home caption uses one compact block per customer: `👤` name, `🌐` summed
reconciled panel bytes/cost, and `💰` cash balance. Negative cash has only the
`(⚠️ بدهکار)` suffix. Positive/zero balances have no separate status badge.
The operator's three-line billing/rate/navigation footer is included once.
Partial permissions still hide shared balances; incomplete checkpoints prevent
inventing a zero total. Two-column panel buttons and media behavior are unchanged.
All production captions were checked against Telegram's UTF-16 photo-caption limit.

Customer-facing speed direction: download (`📥`/`DL`) is server **TX**;
upload (`📤`/`UP`) is server **RX**. Raw export counter names remain unchanged.
Both the caption and native PNG use this mapping.
