#!/usr/bin/env python3
"""Read actual protected O3 Xray configurations and listener sockets on one server."""
import json
import pathlib
import subprocess
import sys

rows = []
for name in subprocess.check_output(['docker', 'ps', '--format', '{{.Names}}']).decode().splitlines():
    if not name.startswith('o3-p'):
        continue
    row = {'container': name, 'protected': False}
    processes = subprocess.check_output(['docker', 'top', name, '-eo', 'pid,args']).decode()
    for line in processes.splitlines()[1:]:
        if 'xray-real' not in line:
            continue
        pid = line.split()[0]
        for descriptor in pathlib.Path('/proc/' + pid + '/fd').glob('*'):
            try:
                if 'o3-xray-policy' not in str(descriptor.resolve()):
                    continue
                cfg = json.loads(descriptor.read_text())
                rule = cfg['routing']['rules'][0]
                row['protected'] = (rule.get('protocol') == ['bittorrent'] and
                                    rule.get('ruleTag') == 'o3-deny-bittorrent')
                blocked = any(out.get('tag') == rule.get('outboundTag') and
                              out.get('protocol') == 'blackhole' for out in cfg['outbounds'])
                clients = [x for x in cfg['inbounds'] if x.get('protocol') in
                           ('vless', 'vmess', 'shadowsocks', 'trojan', 'socks', 'http', 'mixed')]
                sniffed = all(x.get('sniffing', {}).get('enabled') is True and
                              x.get('sniffing', {}).get('metadataOnly') is False for x in clients)
                covered = {x.get('tag') for x in clients}.issubset(set(rule.get('inboundTag', [])))
                row['protected'] = row['protected'] and blocked and sniffed and covered
                row['clients'] = sum(len(x.get('settings', {}).get('clients', []))
                                     for x in cfg['inbounds'])
                row['inbounds'] = len(rule.get('inboundTag', []))
                state = json.loads(subprocess.check_output(['docker', 'inspect', name]))[0]
                sockets = subprocess.check_output([
                    'nsenter', '-t', str(state['State']['Pid']), '-n', 'ss', '-lntH']).decode()
                ports = {int(line.split()[3].rsplit(':', 1)[1]) for line in sockets.splitlines()}
                expected = {x['port'] for x in cfg['inbounds']
                            if isinstance(x.get('port'), int) and x.get('protocol') != 'dokodemo-door'}
                row['missing_tcp'] = sorted(expected - ports)
            except (OSError, ValueError, KeyError) as error:
                row['error'] = str(error)[:150]
    rows.append(row)
print(json.dumps(rows), flush=True)
sys.exit(1 if not rows or any(not r['protected'] or r.get('missing_tcp') or r.get('error') for r in rows) else 0)
