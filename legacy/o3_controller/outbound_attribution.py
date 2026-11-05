"""Exact authenticated socket/NAT evidence. Missing or ambiguous tuples stay unresolved."""
import ipaddress
import json
import re

SCHEMA = '''CREATE TABLE IF NOT EXISTS outbound_nat_evidence (
 zone_id TEXT NOT NULL, instance_id TEXT NOT NULL, boot_id TEXT NOT NULL,
 sequence BIGINT NOT NULL, observed_at_ms BIGINT NOT NULL,
 network TEXT NOT NULL, local_ip TEXT NOT NULL, local_port INTEGER NOT NULL,
 destination TEXT NOT NULL, destination_port INTEGER NOT NULL,
 public_ip TEXT NOT NULL, public_port INTEGER NOT NULL, conntrack_id TEXT NOT NULL,
 PRIMARY KEY(zone_id,instance_id,boot_id,sequence));
 CREATE INDEX IF NOT EXISTS outbound_nat_time ON outbound_nat_evidence(observed_at_ms);
 CREATE INDEX IF NOT EXISTS outbound_nat_socket ON outbound_nat_evidence
 (zone_id,network,local_ip,local_port,destination,destination_port,observed_at_ms);
 CREATE INDEX IF NOT EXISTS outbound_nat_public ON outbound_nat_evidence
 (public_ip,public_port,observed_at_ms)'''


def initialize(db):
    for sql in SCHEMA.split(';'):
        if sql.strip(): db.execute(sql)


def parse_socket(text):
    if 'O3_SOCKET ' not in text: return None
    try:
        row = json.loads(text.split('O3_SOCKET ', 1)[1])
        if row.get('version') != 1 or row.get('kind') != 'xray_socket_open' or row.get('network') not in ('tcp','udp'): return None
        if not row.get('user_key') or not row.get('process_started') or not row.get('pid'): return None
        for name in ('local_ip', 'destination'): ipaddress.ip_address(row[name])
        for name in ('local_port', 'destination_port'):
            if not 1 <= int(row[name]) <= 65535: return None
        row['local_addresses'] = [str(ipaddress.ip_address(a)) for a in row.get('local_addresses') or [row['local_ip']]]
        if len(row['local_addresses'])>16 or any(ipaddress.ip_address(a).is_unspecified for a in row['local_addresses']): return None
        return {key: row[key] for key in ('kind','user_key','process_started','pid','session_id',
                'observed_at_ms','network','inbound_tag','local_ip','local_port','destination','destination_port','local_addresses')}
    except (ValueError, KeyError, TypeError): return None


def parse_conntrack(text):
    if not re.search(r'\[(?:NEW|UPDATE|DESTROY)\]', text) or not re.search(r'\b(?:tcp\s+6|udp\s+17)\b', text): return None
    pairs = re.findall(r'\bsrc=(\S+) dst=(\S+) sport=(\d+) dport=(\d+)', text)
    identity = re.search(r'\bid=(\d+)', text)
    if len(pairs) != 2 or not identity: return None
    original, reply = pairs
    try:
        # Restrict to a real TCP SNAT mapping; ingress DNAT and anonymous peers are excluded.
        local, destination, public = map(ipaddress.ip_address, (original[0], original[1], reply[1]))
        if not public.is_global or destination != ipaddress.ip_address(reply[0]): return None
        if int(original[3]) != int(reply[2]): return None
        ports = [int(original[2]), int(original[3]), int(reply[3])]
        if not all(1 <= n <= 65535 for n in ports): return None
        return dict(kind='conntrack_nat', network='udp' if re.search(r'\budp\s+17\b',text) else 'tcp', local_ip=str(local), local_port=ports[0],
                    destination=str(destination), destination_port=ports[1], public_ip=str(public),
                    public_port=ports[2], conntrack_id=identity[1])
    except ValueError: return None


def persist(db, zone, instance, boot, event):
    fields = ('network','local_ip','local_port','destination','destination_port','public_ip','public_port','conntrack_id')
    return db.execute('''INSERT INTO outbound_nat_evidence
        (zone_id,instance_id,boot_id,sequence,observed_at_ms,network,local_ip,local_port,
         destination,destination_port,public_ip,public_port,conntrack_id)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING''',
        (zone,instance,boot,int(event['sequence']),int(event['observed_at_ms']),*(event[k] for k in fields))).rowcount


def correlate(db, record):
    event = record['event']
    if event.get('kind') != 'xray_socket_open': return {'status':'unavailable', 'verified':False}
    observed = int(event['observed_at_ms'])
    addresses=event.get('local_addresses') or [event['local_ip']]
    if not addresses or len(addresses)>16: return {'status':'unresolved_local_address','verified':False}
    placeholders=','.join('?' for _ in addresses)
    rows = db.execute("""SELECT local_ip,public_ip,public_port,conntrack_id FROM outbound_nat_evidence
        WHERE zone_id=? AND boot_id=? AND network=? AND local_ip IN ("""+placeholders+""") AND local_port=?
        AND destination=? AND destination_port=? AND observed_at_ms BETWEEN ? AND ? LIMIT 101""",
        (record['zone_id'],record['boot_id'],event['network'],*addresses,event['local_port'],
         event['destination'],event['destination_port'],observed-2000,observed+2000)).fetchall()
    candidates = {(r['public_ip'],r['public_port'],r['conntrack_id'],r['local_ip']) for r in rows}
    if len(candidates) != 1 or len(rows) > 100:
        return {'status':'ambiguous' if candidates else 'missing_nat', 'verified':False}
    # Reject socket reuse and duplicate claims across processes/containers in the same interval.
    others = db.execute('''SELECT event_json FROM access_session_evidence
        WHERE zone_id=? AND boot_id=? AND observed_at_ms BETWEEN ? AND ? LIMIT 10001''',
        (record['zone_id'],record['boot_id'],observed-2000,observed+2000)).fetchall()
    matches = [json.loads(r['event_json']) for r in others]
    keys = ('network','local_port','destination','destination_port')
    matches = [e for e in matches if e.get('kind')=='xray_socket_open' and all(e.get(k)==event.get(k) for k in keys)
               and set(e.get('local_addresses') or [e.get('local_ip')]) & set(addresses)]
    if len(matches) != 1 or len(others) > 10000:
        return {'status':'ambiguous', 'verified':False}
    public_ip,public_port,identity,local_ip = next(iter(candidates))
    return dict(status='correlated_'+event['network'],verified=True,public_ip=public_ip,public_port=public_port,
                conntrack_id=identity,local_ip=local_ip,method='authenticated_socket_and_exact_kernel_nat_tuple')


def lookup(db, *, public_ip, public_port, start_ms, end_ms, limit=100):
    public_ip = str(ipaddress.ip_address(public_ip))
    if not 1 <= public_port <= 65535 or not 0 <= start_ms < end_ms or end_ms-start_ms > 86_400_000 or not 1 <= limit <= 500:
        raise ValueError('public port and a time window of at most 24 hours are required')
    mappings = db.execute('''SELECT * FROM outbound_nat_evidence WHERE public_ip=? AND public_port=?
        AND observed_at_ms BETWEEN ? AND ? ORDER BY observed_at_ms LIMIT ?''',
        (public_ip,public_port,start_ms-2000,end_ms+2000,limit+1)).fetchall()
    result = {}; truncated = len(mappings)>limit
    for mapping in mappings[:limit]:
        rows = db.execute('''SELECT * FROM access_session_evidence WHERE zone_id=? AND boot_id=?
            AND observed_at_ms BETWEEN ? AND ? LIMIT 10001''',
            (mapping['zone_id'],mapping['boot_id'],mapping['observed_at_ms']-2000,mapping['observed_at_ms']+2000)).fetchall()
        truncated |= len(rows)>10000
        for row in rows[:10000]:
            record=dict(row);record['event']=json.loads(record.pop('event_json'))
            event=record['event']
            if event.get('kind') != 'xray_socket_open' or any(
                    event.get(key) != mapping[key] for key in
                    ('network','local_port','destination','destination_port')) or mapping['local_ip'] not in (event.get('local_addresses') or [event.get('local_ip')]):
                continue
            attribution=correlate(db,record)
            if attribution.get('public_ip')==public_ip and attribution.get('public_port')==public_port:
                record['outbound_attribution']=attribution
                result[(record['zone_id'],record['instance_id'],record['boot_id'],record['sequence'])]=record
    return {'records':list(result.values()),'truncated':truncated,
            'notice':'Only exact captured authenticated socket/NAT matches are returned; no result is not proof of no activity.'}
