#!/usr/bin/env python3
"""Local Bot API webhook ingress/egress with inline-only message replacement."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
from bot_identity import SECONDARY_TOKEN_PATH, configure_secondary, initialize_activity, load_transport

if __name__ == '__main__' and os.environ.get('PANEL_BOT_SECONDARY_INSTANCE') == '1':
    os.environ['TELEGRAM_BOT_TOKEN'] = SECONDARY_TOKEN_PATH.read_text().strip()

import dashboard
import customer_links
import emojipacker
from gateway_webhook import KEY_PATH, PaymentServer
from messages import Messages, initialize
import reminders

bot = dashboard.bot


async def run():
    dashboard.install_callback_deferral()
    photo_file = os.environ.get('PANEL_BOT_MAIN_PHOTO_FILE')
    if photo_file:
        bot.main_photo_path = Path(photo_file)
        bot.main_photo_key = 'main:' + hashlib.sha256(bot.main_photo_path.read_bytes()).hexdigest()
        bot.main_photo_id = os.environ.get('PANEL_BOT_MAIN_PHOTO_ID')
    if os.environ.get('PANEL_BOT_SECONDARY_INSTANCE') == '1':
        configure_secondary(bot)
        customer_links.initialize(bot, dashboard.read_snapshot)
        if not photo_file:
            bot.main_photo_path = Path(bot.DB_PATH).parent / 'secondary-main.jpg'
        initialize(bot)
        initialize_activity(bot)
        reminders.initialize(bot)
        try:
            async with emojipacker.running():
                return await bot.async_main()
        finally:
            await dashboard.messages.close()

    customer_links.initialize(bot, dashboard.read_snapshot)
    initialize(bot)
    if os.environ.get('PANEL_BOT_DUAL') == '1':
        bot.identity_key = bot.BOT_TOKEN.partition(':')[0]
        secondary = load_transport()
        secondary.DB_PATH = bot.DB_PATH
        secondary.BOT_TOKEN = SECONDARY_TOKEN_PATH.read_text().strip()
        secondary.API_URL = f'{bot.BOT_API_BASE}/bot{secondary.BOT_TOKEN}/'
        secondary.PANELS = bot.PANELS
        configure_secondary(secondary)
        if secondary.identity_key == bot.identity_key:
            raise ValueError('Panel bot tokens must identify different bots')
        customer_links.initialize(secondary, dashboard.read_snapshot)
        initialize(secondary)
        initialize_activity(bot)
        bot.secondary = secondary
        dashboard.secondary_messages = Messages(secondary)
    payments = None
    if KEY_PATH.is_file():
        key = KEY_PATH.read_bytes().strip()
        if not key:
            raise ValueError('MehrGateway webhook key is empty')
        payments = PaymentServer(dashboard, key)
        payments.start()
    try:
        async with reminders.running(bot, dashboard.read_snapshot), emojipacker.running():
            return await bot.async_main()
    finally:
        if payments:
            await payments.close()
        await dashboard.messages.close()


if __name__ == '__main__':
    try:
        data = json.loads(dashboard.SNAPSHOT.read_text())
    except (OSError, ValueError):
        data = {"customers": []}
    bot.PANELS = {p['panel_id']: {'name': p['name'], 'kind': 'billing'}
                  for c in data['customers'] for p in c['wallet']['panels']}
    bot.handle_update = dashboard.update
    raise SystemExit(asyncio.run(run()))
