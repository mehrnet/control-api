#!/usr/bin/env python3
"""Apply Premium's operator-provided CDN and tunnel display labels only."""
import copy
import json
from pathlib import Path

from o3_controller.client import panel_client
from o3_controller.config import load_settings
from o3_controller.store import Store

LABELS = {
    'finland': ('🇫🇮 فنلاند', ['پاستیل خرسی 🧸', 'شکلات داغ 🍫', 'براونی صبحگاهی ☀️', 'برف ❄️']),
    'switzerland': ('🇨🇭 سوئیس', ['وال‌استریت 💼', 'کوه آلپ 🏔', 'چیزکیک نیویورکی 🍰', 'قهوه دبل ☕️']),
    'germany': ('🇩🇪 آلمان', ['جناب خان 🎩', 'پیتزای پپرونی 🍕', 'مرغ سوخاری ترد 🍗', 'پاستای آلفردو 🍝']),
    'netherlands': ('🇳🇱 هلند', ['منهتن 🗽', 'بورلی هیلز 🌴', 'وافل پاریسی 🧇', 'آلوچه جنگلی 🍃']),
    'france': ('🇫🇷 فرانسه', ['کروسان اشرافی 🥐', 'تیرامیسوی خانگی ☕️', 'تارت توت‌فرنگی 🍓', 'ماکارانی فرانسوی 🌈']),
    'united_states': ('🇺🇸 آمریکا', ['منهتن 🗽', 'بورلی هیلز 🌴', 'وال‌استریت 💼', 'چیزکیک نیویورکی 🍰']),
}
TUNNELS = {
    'TR Tunnel': ['🇹🇷🇮🇷 ترکیه | باقلوای پسته‌ای 🥮', '🇹🇷🇮🇷 ترکیه | مسقطی شیرازی 🍮'],
    'DE Tunnel': ['🇩🇪🇮🇷 آلمان | برگر نیمه‌شب 🌙', '🇩🇪🇮🇷 آلمان | چیزبرگر دودی 🍔'],
    'NL Tunnel': ['🇳🇱🇮🇷 هلند | لواشک هفت‌رنگ 🍭', '🇳🇱🇮🇷 هلند | لواشک آلبالویی 🍒'],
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
    for tag, names in TUNNELS.items():
        assert len(after[tag]) == len(names) == 2
        for host, name in zip(after[tag], names):
            host['remark'] = name
            changed += 1
    sanitized = copy.deepcopy(after)
    for tag, hosts in sanitized.items():
        for index, host in enumerate(hosts):
            host['remark'] = before[tag][index].get('remark')
    assert sanitized == before, 'refusing any non-label change'
    backup = Path('/app/data/premium-all-host-labels-before-20261108.json')
    if not backup.exists():
        backup.write_text(json.dumps(before, ensure_ascii=False))
        backup.chmod(0o600)
    client.put_json('/api/hosts', after, timeout_seconds=120)
    actual = client.get('/api/hosts')
    assert actual == after
    assert all(actual[tag] == hosts for tag, hosts in before.items()
               if tag not in ('bcdn-direct', 'bcdn-nl', 'bcdn-fr', 'bcdn-us', *TUNNELS))
    for region in LABELS:
        for variant in state[region]['panels']['premium']['variants']:
            variant['remark'] = labels[variant['address']]
    store.save_controller_setting('bcdn_public_hosts', state)
    store.record_audit_event(actor_id='root', actor_role='root', action='panel.bcdn.labels.restore',
        resource_type='panel', resource_id='premium', reason='Apply operator-provided labels to 24 CDN and six tunnel hosts',
        details={'updated_hosts': changed, 'only_labels_changed': True})
    print(json.dumps({'updated_hosts': changed, 'only_labels_changed': True}))


if __name__ == '__main__':
    main()
