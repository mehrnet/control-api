"""Restrict a rendered update to files owned by existing, unchanged containers."""
import copy


def restrict(previous: dict, candidate: dict, names: tuple[str, ...]) -> dict:
    selected = set(names)
    if not selected or len(selected) != len(names):
        raise ValueError('material update needs unique container names')
    old = {c['name']: c for c in previous.get('containers', [])}
    new = {c['name']: c for c in candidate.get('containers', [])}
    if any(name not in old or new.get(name) != old[name] for name in selected):
        raise ValueError('material update cannot create or change a container')
    before = {(m['container'], m['path']) for m in previous.get('materials', []) if m['container'] in selected}
    updates = [m for m in candidate.get('materials', []) if m['container'] in selected]
    after = {(m['container'], m['path']) for m in updates}
    if not before or before != after or len(after) != len(updates):
        raise ValueError('material update must preserve the existing file set')
    result = copy.deepcopy(previous)
    by_key = {(m['container'], m['path']): m for m in updates}
    result['materials'] = [copy.deepcopy(by_key.get((m['container'], m['path']), m))
                           for m in previous['materials']]
    return result
