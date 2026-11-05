"""Read-only topology projection for stock and extended PasarGuard APIs."""
import copy
import hashlib
import threading
import time
import urllib.parse
from .egress import compact_core

_cache = {}
_lock = threading.Lock()
MAX_CORE_BYTES = 32 * 1024 * 1024


def core_projection(client, core_ids, *, fingerprint=False):
    from .client import PanelError
    selected = sorted(set(map(str, core_ids)))
    if not selected: return []
    if len(selected)>64: raise PanelError('too many scoped cores for one inventory request')
    key = (client.config.id, client.config.base_url, tuple(selected),
           hashlib.sha256(str(client.token or '').encode()).hexdigest())
    with _lock:
        cached = _cache.get(key)
        if fingerprint and cached and time.monotonic()-cached[0]<60:
            return copy.deepcopy(cached[1])
    query = urllib.parse.urlencode([('ids',value) for value in selected])
    try:
        response = client.get('/api/o3/inventory/cores?'+query)
        if not isinstance(response,dict) or not isinstance(response.get('cores'),list):
            raise PanelError('invalid projected core inventory')
        cores = [compact_core(c) for c in response['cores'] if isinstance(c,dict) and str(c.get('id')) in selected]
    except PanelError as exc:
        if 'HTTP Error 404' not in str(exc): raise
        # Stock API: bound the response and discard clients/secrets at the boundary.
        cores = []
        for identity in selected:
            path = '/api/core/'+urllib.parse.quote(identity,safe='')
            raw = client._request(path, max_bytes=MAX_CORE_BYTES)
            if not isinstance(raw,dict) or not isinstance(raw.get('config'),dict):
                raise PanelError('invalid native core inventory')
            cores.append(compact_core(raw))
    if {str(c.get('id')) for c in cores} != set(selected):
        raise PanelError('scoped core inventory is incomplete')
    with _lock:
        if len(_cache)>=64: _cache.pop(next(iter(_cache)))
        _cache[key] = (time.monotonic(),copy.deepcopy(cores))
    return cores
