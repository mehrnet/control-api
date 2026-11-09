"""The operator's O3 connection-resilience profile; preserve unrelated settings."""
from copy import deepcopy
import json

SECONDS = 3600
HANDSHAKE = 30
H_KEEP_ALIVE = 25
SOCKOPT = {'tcpKeepAliveIdle': 90, 'tcpUserTimeout': 180000}
PROFILE = 'o3-xray-resilience-20261109'


def stream_updated(stream):
    value = deepcopy(stream)
    if not isinstance(value, dict):
        raise ValueError('invalid stream settings')
    value.setdefault('sockopt', {}).update(SOCKOPT)
    if value.get('network') in ('xhttp', 'splithttp'):
        settings = value.setdefault('xhttpSettings', {})
        settings.setdefault('xmux', {})['hKeepAlivePeriod'] = H_KEEP_ALIVE
        # Some exporters/clients use a nested Extra object. Preserve its format.
        extra = settings.get('extra')
        if extra is not None:
            encoded = isinstance(extra, str)
            if encoded: extra = json.loads(extra)
            extra.setdefault('xmux', {})['hKeepAlivePeriod'] = H_KEEP_ALIVE
            settings['extra'] = json.dumps(extra) if encoded else extra
    return value


def eligible(item):
    return (item.get('protocol') not in ('blackhole', 'dns')
            and not str(item.get('tag', '')).lower().startswith('api'))


def updated(core):
    value = deepcopy(core)
    levels = value.setdefault('policy', {}).setdefault('levels', {})
    if not isinstance(levels, dict): raise ValueError('invalid policy levels')
    levels.setdefault('0', {})
    for level in levels.values():
        if not isinstance(level, dict): raise ValueError('invalid policy level')
        level.update(connIdle=SECONDS, handshake=HANDSHAKE)
    for kind in ('inbounds', 'outbounds'):
        for item in value.get(kind, []):
            if eligible(item):
                item['streamSettings'] = stream_updated(item.get('streamSettings') or {})
    return value


def values(core):
    return {key: level.get('connIdle') for key, level in core.get('policy', {}).get('levels', {}).items()}


def report(core, *, runtime=False):
    levels = core.get('policy', {}).get('levels', {})
    errors = []
    if not levels: errors.append('missing policy levels')
    for name, level in levels.items():
        if level.get('connIdle') != SECONDS or level.get('handshake') != HANDSHAKE:
            errors.append('policy/' + name)
    for kind in ('inbounds', 'outbounds'):
        for index, item in enumerate(core.get(kind, [])):
            if not eligible(item): continue
            stream = item.get('streamSettings') or {}
            if ((any(stream.get('sockopt', {}).get(k) != v for k,v in SOCKOPT.items()))
                    if runtime else stream_updated(stream) != stream):
                errors.append(kind + '/' + str(index))
    return {'levels': {k: {n: v.get(n) for n in ('connIdle', 'handshake')} for k,v in levels.items()},
            'inbounds': len(core.get('inbounds', [])), 'outbounds': len(core.get('outbounds', [])),
            'errors': errors}
