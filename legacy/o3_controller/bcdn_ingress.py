"""Compile isolated HTTP ingress routes for panel-owned XHTTP listeners."""
import base64
import json
import ipaddress
import re

KEY = 'bcdn_ingress'
NAME = 'o3-bcdn-ingress'
TAG = 'bcdn-direct'
COUNTRIES = {'us': 1, 'fr': 2, 'nl': 3, 'uk': 4}


def inbound(port: int, path: str) -> dict:
    validate_path(path)
    if not 1024 <= port <= 65535:
        raise ValueError('invalid inbound port')
    country = path.rstrip('/').split('/')[-1]
    tag = 'bcdn-' + country if country in COUNTRIES else TAG
    return {'tag': tag, 'listen': '0.0.0.0', 'port': port, 'protocol': 'vless',
            'settings': {'clients': [], 'decryption': 'none'},
            'streamSettings': {'network': 'xhttp', 'security': 'none',
                               'xhttpSettings': {'path': path, 'mode': 'packet-up',
                                                 'uplinkHTTPMethod': 'GET',
                                                 'xPaddingBytes': '50-250'}}}


def validate_path(path: str) -> None:
    if not re.fullmatch(r'/p/[a-z0-9]{4,32}/(?:(?:us|fr|nl|uk)/)?', path):
        raise ValueError('ingress path must contain an opaque panel ID')


def country_route(route: dict, country: str) -> dict:
    """Derive an isolated listener without changing the existing direct route."""
    if country not in COUNTRIES or not re.fullmatch(r'/p/[a-z0-9]{4,32}/', route['path']):
        raise ValueError('country route requires a direct panel path')
    port = int(route['port']) + 100 * COUNTRIES[country]
    result = {**route, 'path': route['path'] + country + '/', 'port': port,
              'country': country, 'tag': 'bcdn-' + country}
    inbound(port, result['path'])
    return result


def render(routes: list[dict]) -> str:
    lines = ['worker_processes auto;', 'worker_rlimit_nofile 65536;', 'pid /tmp/nginx.pid;',
             'error_log /dev/stderr warn;',
             'events { worker_connections 8192; }', 'http {',
             '  access_log off;', '  server_tokens off;',
             '  client_body_temp_path /tmp/client_body;',
             '  proxy_temp_path /tmp/proxy_temp;',
             '  server {', '    listen 8080;', '    client_max_body_size 0;',
             '    location = /_health { return 200 "ok\\n"; }',
             '    location / { return 404; }']
    seen = set()
    upstreams = {}
    for route in sorted(routes, key=lambda row: row['path']):
        path = route['path']; validate_path(path)
        if path in seen:
            raise ValueError('duplicate ingress path')
        seen.add(path)
        address = ipaddress.IPv4Address(route['ipv4'])
        if not address.is_private or address.is_loopback or address.is_unspecified:
            raise ValueError('ingress backend must be a private container IPv4')
        port = int(route['port'])
        if not 1024 <= port <= 65535:
            raise ValueError('invalid backend port')
        name = 'o3_' + str(address).replace('.', '_') + '_' + str(port)
        upstreams[name] = f'{address}:{port}'
        lines += [f'    location ^~ {path} {{', f'      proxy_pass http://{name};',
                  '      proxy_http_version 1.1;', '      proxy_set_header Connection "";',
                  '      proxy_set_header Host $host;',
                  '      proxy_request_buffering off;', '      proxy_buffering off;',
                  '      proxy_cache off;', '      proxy_next_upstream off;',
                  '      proxy_connect_timeout 5s;', '      proxy_read_timeout 3600s;',
                  '      proxy_send_timeout 3600s;', '    }']
    groups = []
    for name, address in sorted(upstreams.items()):
        groups += [f'  upstream {name} {{', f'    server {address};',
                   '    keepalive 16;', '    keepalive_requests 1000;',
                   '    keepalive_timeout 60s;', '  }']
    server_index = lines.index('  server {')
    lines[server_index:server_index] = groups
    return '\n'.join(lines + ['  }', '}', ''])


BOOTSTRAP = '''#!/bin/sh
set -eu
conf=/var/lib/o3-node/nginx.conf
nginx -t -c "$conf"
nginx -c "$conf"
previous=$(sha256sum "$conf")
trap 'nginx -s quit -c "$conf"; exit 0' TERM INT
while kill -0 "$(cat /tmp/nginx.pid)" 2>/dev/null; do
  sleep 5 & wait $! || true
  current=$(sha256sum "$conf")
  if [ "$current" != "$previous" ] && nginx -t -c "$conf"; then
    nginx -s reload -c "$conf"
    previous=$current
  fi
done
exit 1
'''


def compile_state(state: dict, config: dict, ipv4: str) -> None:
    if not config.get('enabled'):
        return
    image = config.get('image', '')
    if not re.fullmatch(r'nginx:[a-z0-9.-]+@sha256:[a-f0-9]{64}', image):
        raise ValueError('ingress requires a pinned nginx image digest')
    by_name = {c['name']: c for c in state['containers']}
    routes = []
    for route in config.get('routes', []):
        target = by_name.get(route['container'])
        if target is None:
            raise ValueError('ingress target container is absent')
        routes.append({**route, 'ipv4': target['ipv4']})
    text = render(routes)
    state['containers'].append({
        'name': NAME, 'panel_id': 'o3-ingress', 'image': image, 'ipv4': ipv4,
        'mounts': [{'source': f'/var/lib/o3/{NAME}', 'target': '/var/lib/o3-node'}],
        'entrypoint': '/bin/sh', 'command': ['/var/lib/o3-node/start.sh'],
        'health_tcp_port': 8080, 'health_timeout_seconds': 60,
        'pull': 'if-not-present', 'recreate': True,
    })
    for name, content, mode in [('nginx.conf', text, 0o644), ('start.sh', BOOTSTRAP, 0o644)]:
        state['materials'].append({'container': NAME, 'path': name,
                                   'content_base64': base64.b64encode(content.encode()).decode(),
                                   'mode': mode})
    state['routes'].append({'public_port': 18080, 'destination_ip': ipv4, 'destination_port': 8080,
                            'protocol': 'tcp', 'mode': 'local', 'panel_id': 'o3-ingress', 'scope': 'management',
                            'inbound_id': 'bcdn-http-ingress'})
    state['retire_containers'] = [n for n in state.get('retire_containers', []) if n != NAME]


def is_ingress_inbound(value: dict) -> bool:
    tags = {TAG, *('bcdn-' + country for country in COUNTRIES)}
    stream = value.get('streamSettings') or {}
    if isinstance(stream, str):
        stream = json.loads(stream)
    if value.get('tag') not in tags and value.get('remark') not in tags:
        # Native 3x-ui normalizes tags; subscription naming can leave remarks blank.
        match = re.fullmatch(r'(?:n[1-9][0-9]*-)?in-(48[0-9]{3})-tcp', str(value.get('tag', '')))
        path = (stream.get('xhttpSettings') or {}).get('path', '')
        try:
            validate_path(path)
            country = path.rstrip('/').split('/')[-1]
            port = int(value.get('port') or 0)
            if not match or port != int(match[1]) or port // 100 != 480 + COUNTRIES.get(country, 0):
                return False
        except (TypeError, ValueError):
            return False
    return (value.get('protocol') == 'vless' and stream.get('network') == 'xhttp'
            and stream.get('security', 'none') == 'none')
