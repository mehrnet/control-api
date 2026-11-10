"""Netping-only canary migration. Run prepare, then publish after HTTPS is ready."""
import argparse
import copy
import json
import socket
from pathlib import Path
from urllib.parse import urlsplit

from o3_controller.client import panel_client
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.zone_dns import ZoneDNSManager

OLD, NEW = 'netping.tr', '1c3.ir'
ROOT = Path('/app/data/netping-canary-20261110')


def rename(value):
    if isinstance(value, str):
        return value.replace(OLD, NEW)
    if isinstance(value, list):
        return [rename(v) for v in value]
    if isinstance(value, dict):
        return {k: rename(v) for k, v in value.items()}
    return value


def backup(name, value):
    ROOT.mkdir(mode=0o700, exist_ok=True)
    path = ROOT / (name + '.json')
    if not path.exists():
        path.write_text(json.dumps(value, ensure_ascii=False))
        path.chmod(0o600)


def main():
    args = argparse.ArgumentParser()
    args.add_argument('phase', choices=['prepare', 'publish'])
    phase = args.parse_args().phase
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    cf = ZoneDNSManager(store)._client()
    zones = {z['name']: z['id'] for z in cf.list_zones()}
    old = cf.list_records(zones[OLD])
    new = cf.list_records(zones[NEW])
    backup('old-dns', old)
    backup('new-dns', new)
    if phase == 'prepare':
        # Leave the unrelated apex, mail and existing services on 1c3.ir alone.
        wanted = [r for r in old if r['name'].endswith('.' + OLD)
                  and r['type'] in ['A', 'AAAA', 'CNAME']]
        posts = []
        for r in wanted:
            name, content = rename(r['name']), rename(r['content'])
            found = [n for n in new if n['name'] == name]
            if found:
                assert len(found) == 1 and found[0]['type'] == r['type'] and found[0]['content'] == content, name
                continue
            posts.append(dict(type=r['type'], name=name, content=content,
                              ttl=r['ttl'], proxied=r.get('proxied', False),
                              comment='O3 Netping canary domain migration'))
        if posts:
            cf.batch_records(zones[NEW], posts=posts)
        actual = cf.list_records(zones[NEW])
        assert all(any(n['name'] == rename(r['name']) and n['type'] == r['type']
                       and n['content'] == rename(r['content']) for n in actual) for r in wanted)
        print(json.dumps({'phase': phase, 'records_verified': len(wanted), 'created': len(posts)}))
        return
    panel = panel_client(store.panel_config('netping'))
    panel.authenticate()
    hosts = panel.get('/api/hosts')
    backup('hosts-before', hosts)
    state = store.controller_setting('bcdn_public_hosts')
    backup('bcdn-state-before', state)
    core = panel.get('/api/core/config')
    streams = {i['tag']: i.get('streamSettings', {}) for i in core['inbounds']}
    metadata = {}
    for country, group in state.items():
        if not isinstance(group, dict):
            continue
        entry = group.get('panels', {}).get('netping')
        if entry:
            for variant in entry.get('variants', []):
                metadata[variant['address']] = (country, variant)
    after = copy.deepcopy(hosts)
    labels = {}
    for tag, entries in after.items():
        stream = streams[tag]
        for host in entries:
            address = host['address']
            try:
                ip = socket.gethostbyname(address)
            except socket.gaierror:
                ip = "DNS-UNRESOLVED"
            if address in metadata:
                country, variant = metadata[address]
                x = stream['xhttpSettings']
                # Marzban exporter currently omits uplinkHTTPMethod: actual client default is POST.
                host['remark'] = (f"TEST {country.upper()} | VLESS XHTTP {x['mode']} POST TLS/h2"
                                  f" | {ip}:443 | {host['sni']}"
                                  ' | P50-250 U1M I30 K25')
            else:
                location = tag.rsplit('-', 1)[-1]
                host['remark'] = f"TEST {location} | VMESS TCP NONE | {ip}:{host['port']}"
            labels[address] = host['remark']
    after = rename(after)
    panel.put_json('/api/hosts', after, timeout_seconds=180)
    assert panel.get('/api/hosts') == after
    records = {r['name']: r for r in cf.list_records(zones[NEW])}
    for group in state.values():
        if not isinstance(group, dict):
            continue
        entry = group.get('panels', {}).get('netping')
        if not entry:
            continue
        for variant in entry.get('variants', []):
            variant['remark'] = labels[variant['address']]
        updated = rename(entry)
        updated['dns_zone_id'] = zones[NEW]
        updated.pop('dns_provider', None)
        for variant in updated.get('variants', []):
            variant['dns_record_id'] = records[variant['address']]['id']
        updated['dns_record_id'] = updated['variants'][0]['dns_record_id']
        updated['remark'] = updated['variants'][0]['remark']
        group['panels']['netping'] = updated
    store.save_controller_setting('bcdn_public_hosts', state)
    with store.connect() as db:
        row = dict(db.execute("SELECT * FROM panel_registry WHERE panel_id='netping'").fetchone())
        backup('registry-before', row)
        db.execute('UPDATE panel_registry SET base_url=?,monitored_subscription_url=? WHERE panel_id=?',
                   (rename(row['base_url']), rename(row['monitored_subscription_url']), 'netping'))
    # Validate the replacement endpoint with the actual stored credentials.
    check = panel_client(store.panel_config('netping'))
    check.authenticate()
    assert check.get('/api/hosts') == after
    store.save_controller_setting('netping_canary', {'enabled': True, 'panel_id': 'netping',
                                  'domain': NEW, 'purpose': 'XHTTP transport canary',
                                  'label_profile': 'packet-up POST padding50-250 upload1M interval30 keepalive25'})
    store.record_audit_event(actor_id='root', actor_role='root', action='panel.canary.configure',
                            resource_type='panel', resource_id='netping',
                            reason='Operator designated Netping as canary and requested 1c3.ir migration',
                            details={'hosts': sum(map(len, after.values())), 'domain': NEW})
    print(json.dumps({'phase': phase, 'hosts_verified': sum(map(len, after.values())),
                      'base_url': rename(row['base_url'])}))


if __name__ == '__main__':
    main()
