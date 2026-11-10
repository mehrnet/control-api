#!/usr/bin/env python3
"""Non-disruptive, ingress-only CDN wire counters in the nginx network namespace."""
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import uuid

TABLE = 'o3_cdn_meter'


def run(argv, text=None):
    return subprocess.check_output(argv, input=text, text=True, timeout=15)


def meters(routes, addresses, config):
    result = []
    seen = set()
    for route in routes:
        panel = route['panel_id']
        path = route['path']
        port = int(route['port'])
        address = str(ipaddress.IPv4Address(addresses[route['container']]))
        if not re.fullmatch(r'[a-z0-9-]+', panel):
            raise ValueError('invalid panel')
        if not re.fullmatch(r'/p/[a-z0-9]{4,32}/(?:(us|fr|nl|uk)/)?', path):
            raise ValueError('invalid path')
        if not 48000 <= port < 48500 or not ipaddress.ip_address(address).is_private:
            raise ValueError('invalid receiver')
        if (address, port) in seen:
            raise ValueError('duplicate receiver would double count')
        seen.add((address, port))
        block = re.search(r'location\s+\^~\s+' + re.escape(path) + r'\s*\{([^}]+)\}', config)
        target = re.search(r'proxy_pass\s+http://([^;\s]+)\s*;', block[1]) if block else None
        endpoint = f'{address}:{port}'
        mapped = target[1] if target else None
        if mapped and re.fullmatch(r'[a-zA-Z0-9_]+', mapped):
            groups = re.findall(r'upstream\s+' + re.escape(mapped) + r'\s*\{([^}]+)\}', config)
            servers = re.findall(r'\bserver\s+([^;\s]+)\s*;', groups[0]) if len(groups) == 1 else []
            mapped = servers[0] if len(servers) == 1 else None
        if mapped != endpoint:
            raise ValueError('running nginx map differs from metering definition')
        identity = hashlib.sha256(f'{panel}|{path}|{address}|{port}'.encode()).hexdigest()[:20]
        result.append({'meter_id': 'cdn-' + identity, 'panel_id': panel,
                       'backend_id': route['container'], 'backend_ip': address,
                       'scope': 'edge', 'edge_accounted': True, 'public_port': port,
                       'inbound_id': path, 'inbound_tag': route.get('tag', 'bcdn-direct'),
                       'protocol': 'tcp', 'core_id': str(route.get('core_id', ''))})
    return result


def additions(items, existing):
    lines = []
    for item in items:
        key = item['meter_id'].replace('-', '_')
        for direction, chain, match in (
            ('up', 'upload', f"ip daddr {item['backend_ip']} tcp dport {item['public_port']}"),
            ('down', 'download', f"ip saddr {item['backend_ip']} tcp sport {item['public_port']}"),
        ):
            name = key + '_' + direction
            if name in existing:
                continue
            lines += [f'add counter ip {TABLE} {name}',
                      f'add rule ip {TABLE} {chain} {match} counter name {name}']
    return lines


def main():
    routes = json.load(sys.stdin)
    names = sorted({'o3-bcdn-ingress', *(r['container'] for r in routes)})
    info = json.loads(run(['docker', 'inspect', *names]))
    by_name = {i['Name'].lstrip('/'): i for i in info}
    ingress = by_name['o3-bcdn-ingress']
    if not ingress['State']['Running']:
        raise RuntimeError('ingress is not running')
    pid = ingress['State']['Pid']
    inode = os.stat(f'/proc/{pid}/ns/net').st_ino
    addresses = {n: i['NetworkSettings']['Networks']['o3-data']['IPAddress'] for n, i in by_name.items()}
    # Read the mounted configuration; never change nginx or restart a container.
    config = run(['docker', 'exec', 'o3-bcdn-ingress', 'cat', '/var/lib/o3-node/nginx.conf'])
    items = meters(routes, addresses, config)
    command = ['nsenter', '-t', str(pid), '-n', 'nft']
    tables = json.loads(run(command + ['-j', 'list', 'tables']))['nftables']
    if not any(x.get('table', {}).get('name') == TABLE for x in tables):
        epoch = uuid.uuid4().hex
        run(command + ['-f', '-'], f'add table ip {TABLE} {{ comment "{epoch}"; }}\n'
            f'add chain ip {TABLE} upload {{ type filter hook output priority 10; policy accept; }}\n'
            f'add chain ip {TABLE} download {{ type filter hook input priority 10; policy accept; }}\n')
    state = json.loads(run(command + ['-a', '-j', 'list', 'table', 'ip', TABLE]))['nftables']
    table = next(x['table'] for x in state if 'table' in x)
    existing = {x['counter']['name'] for x in state if 'counter' in x}
    lines = additions(items, existing)
    if lines:
        run(command + ['-f', '-'], '\n'.join(lines) + '\n')
    state = json.loads(run(command + ['-a', '-j', 'list', 'table', 'ip', TABLE]))['nftables']
    counters = {x['counter']['name']: x['counter'] for x in state if 'counter' in x}
    for item in items:
        key = item['meter_id'].replace('-', '_')
        for direction, prefix in [('up', 'client_to_backend'), ('down', 'backend_to_client')]:
            counter = counters[key + '_' + direction]
            for unit in ('bytes', 'packets'):
                item[prefix + '_' + unit] = counter[unit]
    if os.stat(f'/proc/{pid}/ns/net').st_ino != inode:
        raise RuntimeError('ingress namespace changed during collection')
    boot = open('/proc/sys/kernel/random/boot_id').read().strip()
    generation = table.get('comment') or f'{boot}:{table["handle"]}'
    print(json.dumps({'counter_epoch': f'cdn:{inode}:{generation}',
                      'sampled_at_ms': time.time_ns() // 1000000, 'counters': items}))


if __name__ == '__main__':
    main()
