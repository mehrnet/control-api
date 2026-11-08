#!/usr/bin/env python3
"""Restore Premium's Persian CDN labels; preserve every non-CDN host."""
import copy
import json
from pathlib import Path

from o3_controller.client import panel_client
from o3_controller.config import load_settings
from o3_controller.store import Store

LABELS = {
    'finland': ('🇫🇮 فنلاند', ['شفق قطبی 🌌', 'گوزن شمالی 🦌', 'دریاچه 🏞️', 'برف ❄️']),
    'switzerland': ('🇨🇭 سوئیس', ['شکلات 🍫', 'کوه آلپ 🏔️', 'پنیر 🧀', 'ساعت ⌚']),
    'germany': ('🇩🇪 آلمان', ['پیتزای خانگی 🍕', 'برلین 🐻', 'قلعه 🏰', 'قطار 🚄']),
    'netherlands': ('🇳🇱 هلند', ['آمستردام 🌷', 'آسیاب بادی 🌬️', 'دوچرخه 🚲', 'آفتابگردان 🌻']),
    'france': ('🇫🇷 فرانسه', ['پاریس 🗼', 'کروسان 🥐', 'نان باگت 🥖', 'هنر 🎨']),
    'united_states': ('🇺🇸 آمریکا', ['عقاب 🦅', 'نیویورک 🗽', 'هالیوود 🎬', 'فضانورد 🚀']),
}


def main():
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    state = store.controller_setting('bcdn_public_hosts')
    client = panel_client(store.panel_config('premium'))
    before = client.get('/api/hosts')
    after = copy.deepcopy(before)
    labels = {}
    for region, (country, names) in LABELS.items():
        for variant in state[region]['panels']['premium']['variants']:
            labels[variant['address']] = country + ' | ' + names[int(variant['index']) - 1]
    assert len(labels) == 24 and len(set(labels.values())) == 24
    changed = 0
    for tag, hosts in after.items():
        for host in hosts:
            if host.get('address') in labels:
                assert tag in ('bcdn-direct', 'bcdn-nl', 'bcdn-fr', 'bcdn-us')
                host['remark'] = labels[host['address']]
                changed += 1
    assert changed == 24
    backup = Path('/app/data/premium-bcdn-labels-before-20261108.json')
    if not backup.exists():
        backup.write_text(json.dumps(before, ensure_ascii=False))
        backup.chmod(0o600)
    client.put_json('/api/hosts', after, timeout_seconds=120)
    actual = client.get('/api/hosts')
    assert actual == after
    assert all(actual[tag] == hosts for tag, hosts in before.items()
               if tag not in ('bcdn-direct', 'bcdn-nl', 'bcdn-fr', 'bcdn-us'))
    for region in LABELS:
        for variant in state[region]['panels']['premium']['variants']:
            variant['remark'] = labels[variant['address']]
    store.save_controller_setting('bcdn_public_hosts', state)
    store.record_audit_event(actor_id='root', actor_role='root', action='panel.bcdn.labels.restore',
        resource_type='panel', resource_id='premium', reason='Restore unique Persian names and emojis',
        details={'updated_hosts': changed, 'non_cdn_hosts_unchanged': True})
    print(json.dumps({'updated_hosts': changed, 'non_cdn_hosts_unchanged': True}))


if __name__ == '__main__':
    main()
