"""Emergency in-place restoration of migrated inbounds from pre-XHTTP backups."""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
from dataclasses import replace
from pathlib import Path

from o3_controller.client import XUIClient, panel_client, parse_marzban_host_id
from o3_controller.store import Store
from scripts.optimize_o3_cores import request_json


def obj(value):
    return json.loads(value) if isinstance(value, str) else copy.deepcopy(value or {})


def restore(current, original):
    result = copy.deepcopy(current)
    result['protocol'] = original['protocol']
    if 'disableFlow' in current:
        # Modern 3x-ui stores shared clients separately; inbound updates do not
        # rewrite those users. This per-inbound switch suppresses their flow.
        result['disableFlow'] = True
    stream = obj(original['streamSettings'])
    assert stream['security'] == 'reality'
    stream['network'] = 'tcp'
    result['streamSettings'] = stream
    settings = obj(result.get('settings'))
    settings['decryption'] = 'none'
    settings.pop('flow', None)
    for client in settings.get('clients', []):
        client['flow'] = ''
    result['settings'] = settings
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--panel', action='append')
    args = parser.parse_args()
    store = Store(Path('/app/data/o3.sqlite3'))
    root = Path('/app/backups/ad-hoc/xhttp-migration')
    legacy_root = Path('/app/data/core-backups/xhttp-migration')
    if not root.exists() and legacy_root.exists():
        root = legacy_root
    backup = Path('/app/backups/ad-hoc/reality-restore-' + dt.datetime.now(dt.UTC).strftime('%Y%m%dT%H%M%SZ'))
    originals = {}
    for path in sorted(root.glob('*/*.json')):
        panel, core = path.stem.split('-', 1)
        payload = json.loads(path.read_text())
        for inbound in payload.get('config', payload).get('inbounds', []):
            if obj(inbound.get('streamSettings')).get('security') == 'reality':
                tag = str(inbound.get('tag') or f"xui-{inbound['id']}")
                originals.setdefault((panel, core, tag), (inbound, payload))
    routes = store.routing_overview()['assignments']
    managed = {(r['panel_id'], str(r['host_id'])): r for r in store.managed_hosts()}

    def save(name, value):
        if args.apply:
            backup.mkdir(parents=True, exist_ok=True, mode=0o700)
            p = backup / name
            p.write_text(json.dumps(value, ensure_ascii=False, indent=2))
            p.chmod(0o600)

    for config in store.panel_configs():
        if args.panel and config.id not in args.panel:
            continue
        rows = [r for r in routes if r['panel_id'] == config.id and (config.id, str(r['host_id'])) in managed]
        tags = {(str(r['core_id']), r['inbound_tag']) for r in rows}
        selected = {(core, tag): value for (panel, core, tag), value in originals.items()
                    if panel == config.id and (core, tag) in tags}
        if not selected:
            continue
        config = replace(config, timeout_seconds=180)
        if config.id == 'sanly':
            config = replace(config, base_url='https://127.0.0.1:8005', verify_tls=False)
        client = panel_client(config)
        client.authenticate()
        changed = {}
        if isinstance(client, XUIClient):
            inbounds, groups = client._inventory()
            save(config.id + '-xui.json', {'inbounds': inbounds, 'groups': groups})
            for inbound in inbounds:
                tag = str(inbound.get('tag') or f"xui-{inbound['id']}")
                key = ('xui', tag)
                if key not in selected:
                    continue
                original = selected[key][0]
                updated = restore(inbound, original)
                if args.apply:
                    client._post(f"/panel/api/inbounds/update/{inbound['id']}", updated)
                changed[key] = original
            for group in groups:
                candidates = [old for old in changed.values() if int(old['id']) in [int(i) for i in group.get('inboundIds', [])]]
                if not candidates:
                    continue
                prior_groups = next(iter(selected.values()))[1]['groups']
                prior = next((g for g in prior_groups if g['groupId'] == group['groupId']), None)
                if not prior:
                    raise RuntimeError('missing original XUI host group')
                updated = copy.deepcopy(group)
                for field in ('security','sni','hostHeader','path','alpn','fingerprint','overrideSniFromAddress','keepSniBlank','vlessRoute'):
                    if field in prior:
                        updated[field] = prior[field]
                if args.apply:
                    client._post(f"/panel/api/hosts/update/{group['groupId']}", updated)
            if args.apply:
                live, _ = client._inventory()
                for row in live:
                    key = ('xui', str(row.get('tag') or f"xui-{row['id']}"))
                    if key in changed:
                        assert obj(row['streamSettings'])['security'] == 'reality'
                        assert row.get('disableFlow') or all(not c.get('flow') for c in obj(row['settings']).get('clients', []))
        else:
            pg = config.id in ('sanly', 'n9ne')
            all_hosts = None if pg else client.get('/api/hosts')
            save(config.id + '-hosts.json', all_hosts if all_hosts is not None else [client.host(str(r['host_id'])) for r in rows])
            for core in sorted({key[0] for key in selected}):
                endpoint = f'/api/core/{core}' if pg else '/api/core/config'
                payload = client.get(endpoint)
                current = payload['config'] if pg else payload
                save(config.id + '-' + core + '.json', payload)
                updated = copy.deepcopy(current)
                for index, inbound in enumerate(updated.get('inbounds', [])):
                    key = (core, inbound.get('tag'))
                    if key not in selected:
                        continue
                    updated['inbounds'][index] = restore(inbound, selected[key][0])
                    changed[key] = selected[key][0]
                if args.apply and updated != current:
                    body = {k: payload.get(k) for k in ('name','type','exclude_inbound_tags','fallbacks_inbound_tags')} if pg else updated
                    if pg:
                        body['config'] = updated
                    request_json(client, endpoint + ('?restart_nodes=true' if pg else ''), 'PUT', body)
                if args.apply:
                    actual = client.get(endpoint)
                    for inbound in (actual['config'] if pg else actual)['inbounds']:
                        if (core, inbound.get('tag')) in changed:
                            assert inbound['protocol'] == 'vless'
                            assert inbound['streamSettings']['security'] == 'reality'
            for row in rows:
                key = (str(row['core_id']), row['inbound_tag'])
                if key not in changed:
                    continue
                hid = str(row['host_id'])
                live = client.host(hid) if pg else all_hosts[parse_marzban_host_id(hid)[0]][parse_marzban_host_id(hid)[1]]
                updated = copy.deepcopy(live)
                original_host = managed[(config.id, hid)]['original_payload']
                for field in ('sni','host','path','alpn','fingerprint','use_sni_as_host','transport_settings'):
                    if field in original_host:
                        updated[field] = copy.deepcopy(original_host[field])
                # Inherit the restored core's Reality settings rather than TLS overrides.
                updated['security'] = 'inbound_default'
                updated['path'] = ''
                updated['alpn'] = [] if pg else ''
                updated['fingerprint'] = 'chrome'
                names = obj(changed[key]['streamSettings'])['realitySettings']['serverNames']
                updated['sni'] = names if pg else names[0]
                if args.apply:
                    if pg:
                        client.update_host(hid, updated)
                    else:
                        tag, index = parse_marzban_host_id(hid)
                        all_hosts[tag][index] = updated
            if args.apply and not pg:
                client.put_json('/api/hosts', all_hosts)
        print(json.dumps({'panel': config.id, 'inbounds': len(changed), 'apply': args.apply, 'backup': str(backup)}), flush=True)


if __name__ == '__main__':
    main()
