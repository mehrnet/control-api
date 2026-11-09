#!/usr/bin/env python3
"""Local Bot API webhook ingress and egress on the controller host."""
import json
import dashboard

bot = dashboard.bot

if __name__ == '__main__':
    data = json.loads(dashboard.SNAPSHOT.read_text())
    bot.PANELS = {p['panel_id']: {'name': p['name'], 'kind': 'billing'}
                  for c in data['customers'] for p in c['wallet']['panels']}
    bot.handle_update = dashboard.update
    raise SystemExit(bot.main())
