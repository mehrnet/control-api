"""Exact authenticated socket/NAT evidence. Missing or ambiguous tuples stay unresolved."""
import ipaddress
import json
import re
from decimal import Decimal
from functools import lru_cache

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
    columns={row[1] for row in db.execute('PRAGMA table_info(outbound_nat_evidence)').fetchall()}
    for name,kind in [('flow_key',"TEXT NOT NULL DEFAULT ''"),('last_seen_ms','BIGINT'),('closed','INTEGER NOT NULL DEFAULT 0')]:
        if name not in columns:db.execute('ALTER TABLE outbound_nat_evidence ADD COLUMN '+name+' '+kind)
    db.execute("CREATE INDEX IF NOT EXISTS outbound_nat_connection ON outbound_nat_evidence(flow_key,observed_at_ms) WHERE flow_key<>''")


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


@lru_cache(maxsize=16384)
def _canonical_ip(value):
    # Kernel tuples repeat server/container addresses frequently. Bound both
    # cache cardinality and key length; retain strict ipaddress validation.
    if len(value) > 64:
        raise ValueError('invalid kernel IP address')
    address = ipaddress.ip_address(value)
    return str(address), address.is_global


def parse_conntrack(text):
    if not re.search(r'\[(?:NEW|UPDATE|DESTROY)\]', text) or not re.search(r'\b(?:tcp\s+6|udp\s+17)\b', text): return None
    pairs = re.findall(r'\bsrc=(\S+) dst=(\S+) sport=(\d+) dport=(\d+)', text)
    identity = re.search(r'\bid=(\d+)', text)
    if len(pairs) != 2 or not identity: return None
    original, reply = pairs
    try:
        # Restrict to a real TCP/UDP SNAT mapping; ingress DNAT and anonymous peers are excluded.
        local, destination, public = map(_canonical_ip, (original[0], original[1], reply[1]))
        if not public[1] or destination[0] != _canonical_ip(reply[0])[0]: return None
        if int(original[3]) != int(reply[2]): return None
        ports = [int(original[2]), int(original[3]), int(reply[3])]
        if not all(1 <= n <= 65535 for n in ports): return None
        timestamp=re.match(r'^\[(\d+\.\d+)\]',text)
        timing={'observed_at_ms':int(Decimal(timestamp[1])*1000)} if timestamp else {}
        return dict(**timing,kind='conntrack_nat', network='udp' if re.search(r'\budp\s+17\b',text) else 'tcp', local_ip=local[0], local_port=ports[0],
                    destination=destination[0], destination_port=ports[1], public_ip=public[0],
                    public_port=ports[2], conntrack_id=identity[1], conntrack_event=re.search(r'\[(NEW|UPDATE|DESTROY)\]',text)[1])
    except ValueError: return None


def parse_capture_gap(text):
    if not text.startswith('O3_CAPTURE_GAP '):return None
    try:
        row=json.loads(text[len('O3_CAPTURE_GAP '):])
        if row.get('version')!=1 or row.get('kind')!='xray_capture_gap':return None
        if not 0<int(row['count'])<=2**63-1 or int(row['observed_at_ms'])<=0:return None
        return {key:row[key] for key in ('kind','count','observed_at_ms','pid','process_started')}
    except (ValueError,KeyError,TypeError):return None


def persist(db, zone, instance, boot, event):
    from .nat_lifetimes import persist_batch
    return persist_batch(db,zone,instance,boot,[event])


def correlate(db, record):
    event = record['event']
    if event.get('kind') != 'xray_socket_open': return {'status':'unavailable', 'verified':False}
    observed = int(event['observed_at_ms'])
    addresses=event.get('local_addresses') or [event['local_ip']]
    if not addresses or len(addresses)>16: return {'status':'unresolved_local_address','verified':False}
    placeholders=','.join('?' for _ in addresses)
    rows = db.execute("""SELECT local_ip,public_ip,public_port,conntrack_id,sequence,observed_at_ms FROM outbound_nat_evidence
        WHERE zone_id=? AND boot_id=? AND network=? AND local_ip IN ("""+placeholders+""") AND local_port=?
        AND destination=? AND destination_port=? AND observed_at_ms<=? AND coalesce(last_seen_ms,observed_at_ms)>=? LIMIT 101""",
        (record['zone_id'],record['boot_id'],event['network'],*addresses,event['local_port'],
         event['destination'],event['destination_port'],observed+2000,observed-2000)).fetchall()
    candidates = {(r['public_ip'],r['public_port'],r['conntrack_id'],r['local_ip'],r['sequence'],r['observed_at_ms']) for r in rows}
    if len(candidates) != 1 or len(rows) > 100:
        return {'status':'ambiguous' if candidates else 'missing_nat', 'verified':False}
    # Reject socket reuse and duplicate claims across processes/containers in the same interval.
    others = db.execute('''SELECT event_json FROM access_session_evidence
        WHERE zone_id=? AND boot_id=? AND outcome='xray_socket_open' AND destination_port=? AND observed_at_ms BETWEEN ? AND ? LIMIT 10001''',
        (record['zone_id'],record['boot_id'],event['destination_port'],observed-2000,observed+2000)).fetchall()
    matches = [json.loads(r['event_json']) for r in others]
    keys = ('network','local_port','destination','destination_port')
    matches = [e for e in matches if e.get('kind')=='xray_socket_open' and all(e.get(k)==event.get(k) for k in keys)
               and set(e.get('local_addresses') or [e.get('local_ip')]) & set(addresses)]
    if len(matches) != 1 or len(others) > 10000:
        return {'status':'ambiguous', 'verified':False}
    public_ip,public_port,identity,local_ip,_,_ = next(iter(candidates))
    return dict(status='correlated_'+event['network'],verified=True,public_ip=public_ip,public_port=public_port,
                conntrack_id=identity,local_ip=local_ip,method='authenticated_socket_and_exact_kernel_nat_tuple')


def lookup(db, *, public_ip, public_port, start_ms, end_ms, limit=100):
    public_ip = str(ipaddress.ip_address(public_ip))
    if not 1 <= public_port <= 65535 or not 0 <= start_ms < end_ms or end_ms-start_ms > 86_400_000 or not 1 <= limit <= 500:
        raise ValueError('public port and a time window of at most 24 hours are required')
    mappings = db.execute('''SELECT * FROM outbound_nat_evidence WHERE public_ip=? AND public_port=?
        AND observed_at_ms<=? AND coalesce(last_seen_ms,observed_at_ms)>=? ORDER BY observed_at_ms LIMIT ?''',
        (public_ip,public_port,end_ms+2000,start_ms-2000,limit+1)).fetchall()
    result = {}; truncated = len(mappings)>limit
    for mapping in mappings[:limit]:
        truncated |= int(mapping['last_seen_ms'] or mapping['observed_at_ms']) > mapping['observed_at_ms']+86_400_000
        rows = db.execute('''SELECT * FROM access_session_evidence WHERE zone_id=? AND boot_id=? AND outcome='xray_socket_open' AND destination_port=?
            AND observed_at_ms BETWEEN ? AND ? LIMIT 10001''',
            (mapping['zone_id'],mapping['boot_id'],mapping['destination_port'],mapping['observed_at_ms']-2000,min(int(mapping['last_seen_ms'] or mapping['observed_at_ms'])+2000, mapping['observed_at_ms']+86_400_000))).fetchall()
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
                record['event']['outbound_public_tuple_verified']=True
                result[(record['zone_id'],record['instance_id'],record['boot_id'],record['sequence'])]=record
    return {'records':list(result.values()),'truncated':truncated,
            'notice':'Only exact captured authenticated socket/NAT matches are returned; no result is not proof of no activity.'}
