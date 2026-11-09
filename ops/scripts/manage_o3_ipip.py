#!/usr/bin/env python3
"""Install only explicit, peer-restricted IPv4 egress paths; never replace main routes."""
from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import re
import shutil
from pathlib import Path
import subprocess

ROOT = Path('/etc/o3-egress')
TABLE = 'o3_egress'
CHAIN = 'O3-EGRESS'
CONTAINERS = ('o3-p1-aex', 'o3-p2-fardad-c1', 'o3-p3-n9ne-c1',
    'o3-p4-netping', 'o3-p5-premium', 'o3-p5-premium-rtunnel',
    'o3-p6-sanly-c62', 'o3-p8-kovira-xui')


def run(*args: str, check: bool = True, input: str | None = None):
    result = subprocess.run(args, text=True, input=input, capture_output=True)
    if check and result.returncode:
        raise RuntimeError(f'{args[0]} failed: {result.stderr.strip()}')
    return result


def load(path: Path) -> dict:
    config = json.loads(path.read_text())
    if config['role'] not in {'physical', 'exit'}:
        raise ValueError('invalid role')
    ipaddress.IPv4Address(config['public_ipv4'])
    for tunnel in config['tunnels']:
        if not re.fullmatch(r'o3-[a-z0-9-]{1,12}', tunnel['name']):
            raise ValueError('invalid interface name')
        for key in ['remote_ipv4', 'local_inner', 'remote_inner']:
            ipaddress.IPv4Address(tunnel[key])
        network = ipaddress.IPv4Network(tunnel['local_inner'] + '/30', strict=False)
        if not network.subnet_of(ipaddress.IPv4Network('10.203.0.0/16')) or ipaddress.IPv4Address(tunnel['remote_inner']) not in network:
            raise ValueError('inner addresses must share a reserved /30')
        if not 1400 <= tunnel['mtu'] <= 1480:
            raise ValueError('invalid tunnel MTU')
        if tunnel.get('encap_port', 18403) != 18403:
            raise ValueError('invalid reserved encapsulation port')
        if config['role'] == 'physical' and (not 4101 <= tunnel['table'] <= 4104
                or tunnel['mark'] != 0x3e0000 + tunnel['table'] - 4100):
            raise ValueError('invalid reserved routing table/mark')
    if config['role'] == 'exit' and not re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', config['external_interface']):
        raise ValueError('invalid external interface')
    return config


def iptables(chain: str, *rule: str) -> None:
    if run('iptables', '-w', '-C', chain, *rule, check=False).returncode:
        run('iptables', '-w', '-A', chain, *rule)


def forward_chain() -> str:
    return 'DOCKER-USER' if run('iptables', '-w', '-S', 'DOCKER-USER', check=False).returncode == 0 else 'FORWARD'


def forwarding(config: dict) -> None:
    if not shutil.which('iptables'):
        if config['role'] != 'exit':
            raise ValueError('Docker physical hosts require iptables')
        # Minimal exit hosts use nftables directly and have no Docker DROP chain.
        return
    run('iptables', '-w', '-N', CHAIN, check=False)
    parent = forward_chain()
    if run('iptables', '-w', '-C', parent, '-j', CHAIN, check=False).returncode:
        run('iptables', '-w', '-I', parent, '1', '-j', CHAIN)
    for t in config['tunnels']:
        if config['role'] == 'exit':
            iptables(CHAIN, '-i', t['name'], '-s', t['remote_inner'], '-o', config['external_interface'], '-j', 'ACCEPT')
        else:
            iptables(CHAIN, '-o', t['name'], '-m', 'mark', '--mark', str(t['mark']), '-j', 'ACCEPT')
            iptables(CHAIN, '-o', t['name'], '-s', f'10.204.{t["table"] - 4100}.0/24', '-j', 'ACCEPT')
        iptables(CHAIN, '-i' if config['role'] == 'physical' else '-o', t['name'],
            '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT')


def ensure_rule(priority: int, *rule: str) -> None:
    current = json.loads(run('ip', '-j', 'rule').stdout)
    if not any(int(r.get('priority', -1)) == priority for r in current):
        run('ip', 'rule', 'add', 'priority', str(priority), *rule)
    else:
        # Refuse to overwrite a priority owned by some other route configuration.
        matches = [r for r in current if int(r.get('priority', -1)) == priority]
        expected_table = int(rule[-1])
        if len(matches) != 1 or int(matches[0].get('table', -1)) != expected_table:
            raise ValueError(f'policy priority {priority} is already owned')


def nftables(config: dict, *, validate_only: bool = False) -> None:
    exists = run('nft', 'list', 'table', 'ip', TABLE, check=False).returncode == 0
    lines = ([f'flush table ip {TABLE}'] if exists else []) + [f'table ip {TABLE} {{',
        ' chain outer_guard { type filter hook input priority -20; policy accept;']
    peers = ', '.join(t['remote_ipv4'] for t in config['tunnels'])
    public = config['public_ipv4']
    lines += [f' ip daddr {public} ip protocol ipip ip saddr != {{ {peers} }} counter drop']
    encapsulated = [t['remote_ipv4'] for t in config['tunnels'] if t.get('encap_port')]
    if encapsulated:
        lines += [f' ip daddr {public} udp dport 18403 ip saddr != {{ {", ".join(encapsulated)} }} counter drop']
    lines += [' }', ' chain inner_guard { type filter hook forward priority -20; policy accept;']
    for t in config['tunnels']:
        if config['role'] == 'exit':
            lines += [f' iifname "{t["name"]}" ip saddr != {t["remote_inner"]} counter drop',
                f' iifname "{t["name"]}" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4 }} counter drop']
    lines += [' }', ' chain egress_snat { type nat hook postrouting priority 99; policy accept;']
    for t in config['tunnels']:
        if config['role'] == 'exit':
            lines.append(f' ip saddr {t["remote_inner"]} oifname "{config["external_interface"]}" counter snat to {public}')
        else:
            lines.append(f' oifname "{t["name"]}" counter snat to {t["local_inner"]}')
    lines += [' }', '}']
    rules = '\n'.join(lines) + '\n'
    run('nft', '-c', '-f', '-', input=rules)
    if not validate_only:
        run('nft', '-f', '-', input=rules)


def up(config: dict) -> None:
    nftables(config, validate_only=True)
    run('modprobe', 'ipip')
    if any(t.get('encap_port') for t in config['tunnels']):
        run('modprobe', 'fou')
        listeners = run('ip', 'fou', 'show').stdout
        owned = [line for line in listeners.splitlines() if line.startswith('port 18403 ')]
        if owned and owned != ['port 18403 ipproto 4']:
            raise ValueError('encapsulation port already owned')
        if not owned:
            run('ip', 'fou', 'add', 'port', '18403', 'ipproto', '4')
    run('sysctl', '-q', '-w', 'net.ipv4.ip_forward=1')
    for t in config['tunnels']:
        name = t['name']
        if run('ip', 'link', 'show', name, check=False).returncode:
            run('ip', 'tunnel', 'add', name, 'mode', 'ipip', 'local', config['public_ipv4'],
                'remote', t['remote_ipv4'], 'ttl', '64', 'pmtudisc')
        else:
            observed = json.loads(run('ip', '-j', 'tunnel', 'show', name).stdout)[0]
            if observed.get('local') != config['public_ipv4'] or observed.get('remote') != t['remote_ipv4']:
                raise ValueError(f'{name} belongs to another tunnel')
        if t.get('encap_port'):
            run('ip', 'link', 'set', 'dev', name, 'type', 'ipip', 'encap', 'fou', 'encap-sport', '18403', 'encap-dport', '18403')
        run('ip', 'addr', 'replace', t['local_inner'] + '/30', 'dev', name)
        run('ip', 'link', 'set', name, 'mtu', str(t['mtu']), 'up')
        run('sysctl', '-q', '-w', f'net.ipv4.conf.{name}.rp_filter=2')
        if config['role'] == 'physical':
            table, mark = str(t['table']), str(t['mark'])
            run('ip', 'route', 'replace', 'unreachable', 'default', 'metric', '32760', 'table', table)
            run('ip', 'route', 'replace', 'default', 'dev', name, 'src', t['local_inner'],
                'metric', '10', 'advmss', str(t['mtu'] - 40), 'table', table)
            ensure_rule(18000 + t['table'], 'from', t['local_inner'] + '/32', 'lookup', table)
            ensure_rule(19000 + t['table'], 'fwmark', mark + '/0xffffffff', 'lookup', table)
            ensure_rule(20000 + t['table'], 'from', f'10.204.{t["table"] - 4100}.0/24', 'lookup', table)
    # Docker may have a DROP forwarding policy. Add only narrowly scoped permissions.
    forwarding(config)
    nftables(config)
    sources(config)
    print(json.dumps({'role': config['role'], 'interfaces': [t['name'] for t in config['tunnels']]}))


def sources(config: dict, *, remove: bool = False) -> None:
    """Expose deterministic sendThrough addresses without cross-namespace marks."""
    if config['role'] != 'physical':
        return
    for index, name in enumerate(CONTAINERS, 1):
        result = run('docker', 'inspect', name, check=False)
        if result.returncode:
            continue
        container = json.loads(result.stdout)[0]
        pid = container['State']['Pid']
        if not pid:
            continue
        networks = container['NetworkSettings']['Networks'].values()
        addresses = [n['IPAddress'] for n in networks if n['IPAddress'].startswith('172.31.0.')]
        if len(addresses) != 1:
            raise ValueError(f'{name} needs one managed network address')
        route = json.loads(run('ip', '-j', 'route', 'get', addresses[0]).stdout)[0]
        for t in config['tunnels']:
            source = f'10.204.{t["table"] - 4100}.{index}'
            if remove:
                run('nsenter', '-t', str(pid), '-n', 'ip', 'addr', 'del', source + '/32', 'dev', 'lo', check=False)
                run('ip', 'route', 'del', source + '/32', check=False)
            else:
                run('nsenter', '-t', str(pid), '-n', 'ip', 'addr', 'replace', source + '/32', 'dev', 'lo')
                run('ip', 'route', 'replace', source + '/32', 'via', addresses[0], 'dev', route['dev'])


def down(config: dict) -> None:
    sources(config, remove=True)
    for t in config['tunnels']:
        run('ip', 'link', 'delete', t['name'], check=False)
    if any(t.get('encap_port') for t in config['tunnels']):
        run('ip', 'fou', 'del', 'port', '18403', check=False)
    # Physical policy rules and the unreachable default stay: selected traffic must
    # fail closed when this service stops, rather than escape through the main route.
    run('nft', 'delete', 'table', 'ip', TABLE, check=False)
    if shutil.which('iptables'):
        for parent in ('DOCKER-USER', 'FORWARD'):
            run('iptables', '-w', '-D', parent, '-j', CHAIN, check=False)
        run('iptables', '-w', '-F', CHAIN, check=False)
        run('iptables', '-w', '-X', CHAIN, check=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['up', 'down', 'sources', 'validate'])
    parser.add_argument('--config', type=Path, default=ROOT / 'ipip.json')
    args = parser.parse_args()
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = (ROOT / 'lock').open('w')
    fcntl.flock(lock, fcntl.LOCK_EX)
    value = load(args.config)
    if args.action == 'up':
        up(value)
    elif args.action == 'down':
        down(value)
    elif args.action == 'sources':
        sources(value)
    else:
        print('Configuration valid')
