"""Add explicit country listeners and fail-closed IPv4 outbounds to O3 cores."""
from __future__ import annotations

import copy

from .bcdn_ingress import COUNTRIES, country_route, inbound


def configure(core: dict, route: dict, source_index: int, *, include_inbounds: bool = True) -> dict:
    if not 1 <= source_index <= 8:
        raise ValueError('invalid managed container source index')
    result = copy.deepcopy(core)
    listeners = result.setdefault('inbounds', [])
    outbounds = result.setdefault('outbounds', [])
    rules = result.setdefault('routing', {}).setdefault('rules', [])
    additions = []
    for country, number in COUNTRIES.items():
        row = country_route(route, country)
        tag, port = row['tag'], row['port']
        expected = inbound(port, row['path'])
        existing = [i for i in listeners if i.get('tag') == tag]
        if len(existing) > 1:
            raise ValueError('duplicate country inbound')
        if not include_inbounds:
            pass
        elif existing:
            current = {k: v for k, v in existing[0].items() if k not in {'settings', 'sniffing'}}
            wanted = {k: v for k, v in expected.items() if k not in {'settings', 'sniffing'}}
            if current != wanted:
                raise ValueError('country inbound conflicts with the managed definition')
        else:
            if any(int(i.get('port') or 0) == port for i in listeners):
                raise ValueError('country listener port is already occupied')
            listeners.append(expected)
        outbound = {'tag': 'o3-egress-' + country, 'protocol': 'freedom',
                    'sendThrough': f'10.204.{number}.{source_index}',
                    'settings': {'domainStrategy': 'UseIPv4'}}
        matches = [o for o in outbounds if o.get('tag') == outbound['tag']]
        if matches and matches != [outbound]:
            raise ValueError('reserved country outbound collision')
        if not matches:
            outbounds.append(outbound)
        additions.append({'type': 'field', 'inboundTag': [tag, f'in-{port}-tcp'],
                          'outboundTag': outbound['tag'], 'ruleTag': 'o3-' + tag})
    reserved = {r['ruleTag'] for r in additions}
    rules[:] = [r for r in rules if r.get('ruleTag') not in reserved]
    blocked = {o.get('tag') for o in outbounds if o.get('protocol') == 'blackhole'}
    # Retain explicit protocol/private-IP denial before selecting an egress.
    # A blanket blackhole rule is not a security exception and stays after it.
    security = [index for index, r in enumerate(rules)
                if r.get('outboundTag') in blocked and (r.get('protocol') or r.get('ip'))]
    position = max(security, default=-1) + 1
    rules[position:position] = additions
    return result
