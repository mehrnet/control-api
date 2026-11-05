"""Explicit ingress-to-backend ownership, separate from automatic edge placement."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone

KEY = 'managed_relay_dependencies'


def dependencies(store):
    value = store.controller_setting(KEY, {})
    return value if isinstance(value, dict) else {}


def configure(store, relay_id, backend_ids):
    relay = store.zone_connection(relay_id)
    if not relay or relay['role'] != 'relay':
        raise ValueError('relay must be an enabled relay server')
    selected = sorted(set(backend_ids))
    if not selected or len(selected) > 16:
        raise ValueError('select 1–16 physical backends')
    existing = dependencies(store)
    others = {backend: owner for owner, rows in existing.items() if owner != relay_id
              for backend in rows}
    for backend in selected:
        server = store.zone_connection(backend)
        if not server or server['role'] != 'physical':
            raise ValueError('backend must be an enabled physical server')
        if backend in others:
            raise ValueError('backend already has another managed ingress relay')
        if str(server.get('advertised_ipv4') or '') != str(relay['address']):
            raise ValueError('backend user-facing address must explicitly select this relay')
    # Serialize the shared setting update using the Store writer transaction.
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT value_json FROM controller_settings WHERE setting_key=?', (KEY,)).fetchone()
        latest = json.loads(row['value_json']) if row else {}
        for owner, backends in latest.items():
            if owner != relay_id and set(backends) & set(selected):
                raise ValueError('backend ingress changed concurrently')
        latest[relay_id] = selected
        db.execute("""INSERT INTO controller_settings(setting_key,value_json,updated_at) VALUES (?,?,?)
            ON CONFLICT(setting_key) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at""",
                   (KEY, json.dumps(latest), datetime.now(timezone.utc).isoformat()))
    return selected


def dependent_relays(store, backend_ids):
    wanted = set(backend_ids)
    return sorted(relay for relay, backends in dependencies(store).items() if wanted & set(backends))


def compile_routes(store, relay_id, assignments, observed):
    """Compile only this ingress's assigned customer ports, never management/test ports."""
    backends = dependencies(store).get(relay_id)
    if backends is None:
        return None
    result = {}; sources = {}; zones = {}
    for assignment in assignments:
        backend_id = assignment.get('physical_zone')
        if backend_id not in backends or assignment.get('destination_type', 'physical') != 'physical':
            continue
        if backend_id not in zones:
            zones[backend_id] = store.zone_connection(backend_id)
        zone = zones[backend_id]
        if not zone or zone['role'] != 'physical':
            raise ValueError('managed relay backend unavailable')
        address = str(ipaddress.IPv4Address(zone['address']))
        if backend_id not in sources:
            sources[backend_id] = observed(backend_id)
        port = int(assignment['public_port'])
        matching = [r for r in sources[backend_id] if int(r['public_port']) == port
                    and r.get('panel_id') == assignment['panel_id']]
        if not matching:
            raise ValueError(f'backend {backend_id} has not acknowledged customer port {port}')
        for route in matching:
            protocols = ('tcp', 'udp') if route['protocol'] == 'both' else (route['protocol'],)
            for protocol in protocols:
                identity = protocol, port
                target = address, port
                if identity in result and result[identity]['destination_ip'] != address:
                    raise ValueError(f'conflicting ingress ownership for {protocol}/{port}')
                result[identity] = {**{k: route[k] for k in ('panel_id','inbound_id','core_id','inbound_tag') if k in route},
                    'public_port': port, 'protocol': protocol, 'destination_ip': target[0],
                    'destination_port': port, 'mode': 'relay', 'backend_id': backend_id,
                    'scope': 'hop', 'edge_accounted': False}
    return sorted(result.values(), key=lambda r: (r['public_port'], r['protocol']))


def project_assignments(store, assignments):
    owners = {backend: relay for relay, backends in dependencies(store).items() for backend in backends}
    relays = {relay: store.zone_connection(relay) for relay in set(owners.values())}
    result = []
    for source in assignments:
        row = dict(source); backend = row.get('physical_zone'); relay = owners.get(backend)
        if relay and relays.get(relay):
            row.update(edge_zone=relay, ingress_zone_id=relay)
            row['route_hops'] = [{'zone_id': relay, 'role': 'relay'},
                                 {'zone_id': backend, 'role': 'physical'}]
        result.append(row)
    return result


def planned_assignments(db, backend_ids):
    """Stage additions without allowing an unpromoted preview to replace active forwarding."""
    active = db.execute("SELECT id FROM route_plans WHERE status='active' ORDER BY id DESC LIMIT 1").fetchone()
    if active is None:
        raise ValueError('managed relay requires an active route plan; refusing to clear forwarding')
    rows = [dict(r) for r in db.execute('SELECT * FROM route_assignments WHERE plan_id=?', (active['id'],))]
    owned = [r for r in rows if r.get('physical_zone') in backend_ids]
    occupied = {int(r['public_port']) for r in owned}
    preview = db.execute("SELECT id FROM route_plans WHERE status='preview' ORDER BY id DESC LIMIT 1").fetchone()
    if preview:
        for row in db.execute('SELECT * FROM route_assignments WHERE plan_id=?', (preview['id'],)):
            candidate = dict(row)
            if candidate.get('physical_zone') in backend_ids and int(candidate['public_port']) not in occupied:
                owned.append(candidate)
                occupied.add(int(candidate['public_port']))
    return int(preview['id'] if preview else active['id']), owned
