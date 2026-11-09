#!/usr/bin/env python3
"""Local Bot API webhook ingress/egress with persistent dashboard expiry."""
import asyncio
import json
import dashboard
from messages import initialize

bot = dashboard.bot


async def run():
    initialize(bot)
    expiry = asyncio.create_task(dashboard.messages.timer())
    try:
        return await bot.async_main()
    finally:
        expiry.cancel()
        await asyncio.gather(expiry, return_exceptions=True)


if __name__ == '__main__':
    data = json.loads(dashboard.SNAPSHOT.read_text())
    bot.PANELS = {p['panel_id']: {'name': p['name'], 'kind': 'billing'}
                  for c in data['customers'] for p in c['wallet']['panels']}
    bot.handle_update = dashboard.update
    raise SystemExit(asyncio.run(run()))
