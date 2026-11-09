"""Refresh shared CDN A records from a ranked file without touching panel configs."""
import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import socket

COUNTRIES = ('germany', 'finland', 'switzerland', 'netherlands', 'france', 'united_states', 'united_kingdom')


def allocation(state, lines, count):
    ranked = []
    for line in lines:
        value = line.strip()
        if not value:
            continue
        ipaddress.IPv4Address(value)
        if value not in ranked:
            ranked.append(value)
        if len(ranked) == count:
            break
    if len(ranked) != count:
        raise ValueError('not enough distinct ranked IPv4 addresses')
    variants = [v for country in COUNTRIES[:count // 4] for v in state[country]['variants']]
    if len(variants) != count or len({v['address'] for v in variants}) != count:
        raise ValueError('unexpected managed record inventory')
    # Keep an already-selected healthy candidate in its current DNS slot.
    retained = {v['ipv4'] for v in variants if v['ipv4'] in ranked}
    available = iter(ip for ip in ranked if ip not in retained)
    used = set()
    result = {}
    for variant in variants:
        old = variant['ipv4']
        new = old if old in ranked and old not in used else next(available)
        used.add(new)
        result[variant['address']] = new
    if set(result.values()) != set(ranked):
        raise ValueError('allocation must contain exactly the selected unique IPs')
    return result


def refresh_metadata(state, targets):
    value = deepcopy(state)
    def walk(item):
        if isinstance(item, list):
            for child in item:
                walk(child)
        elif isinstance(item, dict):
            target = item.get('target') or item.get('address')
            if target in targets:
                item['ipv4'] = targets[target]
            for child in list(item.values()):
                walk(child)
            variants = item.get('variants')
            if variants and 'ipv4' in item and 'ipv4' in variants[0]:
                item['ipv4'] = variants[0]['ipv4']
    walk(value)
    return value


def main():
    parser = argparse.ArgumentParser(__doc__)
    parser.add_argument('file', type=Path)
    parser.add_argument('--count', type=int, choices=(24, 28), required=True)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    from o3_controller.config import load_settings
    from o3_controller.store import Store
    from o3_controller.zone_dns import ZoneDNSManager
    original = socket.getaddrinfo
    socket.getaddrinfo = lambda h,p,family=0,type=0,proto=0,flags=0: original(h,p,socket.AF_INET,type,proto,flags)
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    state = store.controller_setting('bcdn_public_hosts')
    targets = allocation(state, args.file.read_text().splitlines(), args.count)
    cf = ZoneDNSManager(store)._client()
    zone = next(z for z in cf.list_zones() if z['name'] == 'w4r.app')
    records = cf.list_records(zone['id'])
    selected = {}
    for name in targets:
        rows = [r for r in records if r['name'] == name]
        if len(rows) != 1 or rows[0]['type'] != 'A' or rows[0].get('proxied'):
            raise ValueError('unexpected record shape: ' + name)
        selected[name] = rows[0]
    changes = [{'name':name, 'before':selected[name]['content'], 'after':ip}
               for name,ip in targets.items() if selected[name]['content'] != ip]
    print(json.dumps({'selected':args.count, 'changes':changes, 'targets':targets}), flush=True)
    if not args.apply:
        return
    root = config.database_path.parent / ('bcdn-dns-refresh-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'))
    root.mkdir(mode=0o700)
    def save(name, value):
        path = root / (name + '.json')
        path.write_text(json.dumps(value, ensure_ascii=False)); path.chmod(0o600)
    save('before', {'state':state, 'records':records})
    save('plan', {'targets':targets, 'source_sha256':hashlib.sha256(args.file.read_bytes()).hexdigest()})
    if store.controller_setting('bcdn_public_hosts') != state:
        raise RuntimeError('CDN metadata changed during planning')
    fresh = cf.list_records(zone['id'])
    for name,row in selected.items():
        actual = next((r for r in fresh if r['id'] == row['id']), None)
        if actual != row:
            raise RuntimeError('DNS record changed during planning: ' + name)
    if changes:
        cf.batch_records(zone['id'], patches=[{'id':selected[c['name']]['id'], 'content':c['after']} for c in changes])
    actual = cf.list_records(zone['id'])
    for name,ip in targets.items():
        rows = [r for r in actual if r['name'] == name]
        if len(rows) != 1 or rows[0]['content'] != ip or rows[0]['type'] != 'A' or rows[0].get('proxied'):
            raise RuntimeError('DNS read-back mismatch: ' + name)
    outside_before = {r['id']:r for r in records if r['name'] not in targets}
    outside_after = {r['id']:r for r in actual if r['name'] not in targets}
    if outside_before != outside_after:
        raise RuntimeError('unrelated DNS records changed; inspect before metadata commit')
    new = refresh_metadata(state, targets)
    if store.controller_setting('bcdn_public_hosts') != state:
        raise RuntimeError('metadata changed after DNS apply; inspect evidence before retry')
    store.save_controller_setting('bcdn_public_hosts', new)
    assert store.controller_setting('bcdn_public_hosts') == new
    save('verified', {'state':new, 'records':actual})
    store.record_audit_event(actor_id='root', actor_role='root', action='dns.cdn.ranked-refresh',
        resource_type='dns_zone', resource_id=zone['id'], reason='Operator requested latest IPS.MCI.txt backend addresses',
        details={'selected':args.count,'changes':changes,'evidence':str(root)})
    print(json.dumps({'verified_records':len(targets),'changed_records':len(changes),'evidence':str(root)}),flush=True)


if __name__ == '__main__':
    main()
