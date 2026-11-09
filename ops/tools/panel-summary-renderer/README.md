# Panel summary native renderer

A persistent TypeScript/Node 24 service backed by @napi-rs/canvas (native
Rust/Skia). Each request draws a new 960×620 canvas and encodes a new PNG. Fonts
are registered once at startup. **No Chromium, DOM, image cache, pre-rendering,
or cached Telegram file IDs.** The Telegram bot remains Python.

The layout preserves the approved dark card: panel title, total recorded decimal
TB, reconciled quota/cost, seven daily bars, missing-day dash, partial-day marker,
and live RX/TX. Vazirmatn text shaping supports Persian, including mixed English
names. Unknown history stays distinct from measured zero. Text is drawn directly;
user input is never interpreted as markup or JavaScript.

## Contract and limits

- `GET /health`: readiness, render count, engine, `image_cache:false`.
- `POST /render`: `{panel, generated_ms}` as supplied by the read-only bot export.
  Returns PNG and `Server-Timing: render;dur=...`; every response is `no-store`.
- Exactly seven daily entries, bounded title/labels, nonnegative safe integer byte
  counters, finite live speeds and explicit nullable fields are validated. Body
  size is limited to 64 KiB. Invalid input returns 400, oversized input 413.
- The endpoint never queries databases or selects accounts. The bot must verify
  panel ownership **before** calling it; no account balances are sent.
- Docker publishes only `127.0.0.1:48902`. The process runs as unprivileged `node`,
  with a read-only root, dropped capabilities, no-new-privileges and CPU/RAM/PID
  limits. Network access is unnecessary for rendering. Native dependencies and
  the Node base image are pinned; the explicit native binding targets production
  Linux x86_64/glibc rather than relying on optional-dependency installation.

## Build and deployment

`npm ci`; `npm run typecheck`; `FONT_PATH=/path/to/Vazirmatn-Regular.ttf npm test`.
Run `FONT_PATH=... npm run benchmark` for changing-input render timings.
Node 24 runs TypeScript via native type stripping; TypeScript is only a dev check.

Install this directory at `/opt/panelowners-summary-renderer`. Copy the existing
`legacy/o3_controller/assets/Vazirmatn-Regular.ttf` to
`/opt/o3-controller/panelowners/Vazirmatn-Regular.ttf`. Build with
`docker compose build`, then install/enable `panelowners-renderer.service` and
install `bot-renderer.conf` under `panelowners-bot.service.d/renderer.conf`.
Only switch the bot's summary.py after health and actual PNG validation pass.
No controller web/worker/agent/panel changes are required.

Rollback: restore `/usr/local/libexec/summary.chromium-backup.py` to summary.py
and restart the bot. The HTML template from the previous release must also be
retained on-host for that rollback; it is no longer part of the active source.
Disable the renderer service only after the bot has switched away.

## Production benchmark (2026-11-09)

101 sequential requests from the controller, actual AEX-CDN panel snapshot, byte
counters changed on **every request**. No image caching. Docker limit: one CPU.

| Measurement | Median | p95 | Maximum |
|---|---:|---:|---:|
| Native drawing + PNG encoding | 101.24 ms | 116.22 ms | 134.20 ms |
| Local HTTP request → complete PNG | 103.88 ms | 132.92 ms | 136.39 ms |

First measured HTTP render: 136.31 ms. A separate call through the deployed
Python wrapper took 161.20 ms. These exclude Telegram upload/delivery and are
sequential-load results, not latency guarantees under concurrency. The prior
Chromium implementation took about two seconds. JSON benchmark evidence is
retained at `/root/panel-skia-benchmark.json` on the controller.
