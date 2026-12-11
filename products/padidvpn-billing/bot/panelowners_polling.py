#!/usr/bin/env python3
"""Controller-hosted Telegram long polling; no public webhook or local API daemon."""
import asyncio
import json
import logging
import signal
from pathlib import Path
import dashboard
import customer_links
from messages import initialize
import emojipacker
import reminders

log = logging.getLogger('panelowners')
bot = dashboard.bot


async def poll():
    try:
        data = json.loads(dashboard.SNAPSHOT.read_text())
    except (OSError, ValueError):
        data = {"customers": []}
    bot.PANELS = {p['panel_id']: {'name': p['name'], 'kind': 'billing'}
                  for c in data['customers'] for p in c['wallet']['panels']}
    customer_links.initialize(bot, dashboard.read_snapshot)
    initialize(bot)
    bot.handle_update = dashboard.update
    identity = await asyncio.to_thread(bot.telegram_call, 'getMe', timeout=15)
    await asyncio.to_thread(bot.telegram_call, 'deleteWebhook', {'drop_pending_updates': 'false'}, timeout=15)
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    offset = int(bot.get_meta('polling_offset') or 0)
    log.info('Polling active for @%s; offset=%s', identity['username'], offset)
    while not stop.is_set():
        try:
            updates = await asyncio.to_thread(bot.telegram_call, 'getUpdates', {
                'offset': offset, 'timeout': 20, 'limit': 20,
                'allowed_updates': '["message","callback_query"]'}, timeout=30)
            for update in updates:
                if stop.is_set():
                    break
                # Persist offset only after dispatch; failed dispatch retries safely.
                if update.get('callback_query') and not dashboard.deferred_callback(update):
                    await bot.answer_callback(str(update['callback_query']['id']))
                await dashboard.update(update)
                offset = max(offset, int(update['update_id']) + 1)
                bot.set_meta('polling_offset', str(offset))
            if updates:
                log.info('Processed %s updates; offset=%s', len(updates), offset)
        except Exception as exc:
            # Exception URLs can contain the Telegram token; log class only.
            log.warning('Telegram dispatch deferred: %s', type(exc).__name__)
            try:
                await asyncio.wait_for(stop.wait(), timeout=5)
            except asyncio.TimeoutError:
                pass


async def run():
    async with reminders.running(bot, dashboard.read_snapshot), emojipacker.running():
        await poll()


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    asyncio.run(run())
