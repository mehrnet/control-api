"""Bounded batch admission of kernel connection lifetimes inside the ingest transaction."""
import hashlib
import json

FIELDS=('network','local_ip','local_port','destination','destination_port','public_ip','public_port','conntrack_id')


def persist_batch(db,zone,instance,boot,events):
    if not events:return 0
    if len(events)>2000:raise ValueError('NAT batch exceeds admission limit')
    keyed=[(hashlib.sha256(json.dumps([zone,instance,boot,*(e[k] for k in FIELDS)]).encode()).hexdigest(),e) for e in events]
    keys=list({key for key,_ in keyed})
    # PostgreSQL cannot infer this partial-index predicate from a large IN
    # list. Spell it out to avoid a full evidence-table scan per batch.
    rows=db.execute("SELECT * FROM outbound_nat_evidence WHERE flow_key<>'' AND flow_key IN ("+','.join('?' for _ in keys)+') LIMIT ?',(*keys,len(keys)*16+1)).fetchall()
    if len(rows)>len(keys)*16:raise ValueError('ambiguous NAT lifetime cardinality exceeds replay bound')
    cache={};inserts=[];updates={}
    for record in rows:cache.setdefault(record['flow_key'],[]).append(dict(record))
    for key,event in keyed:
        observed=int(event['observed_at_ms']);last=max(observed,int(event.get('last_seen_ms') or observed))
        event_type=event.get('conntrack_event','NEW')
        closed=int(bool(event.get('nat_closed')) or event_type=='DESTROY')
        candidates=[r for r in cache.get(key,[]) if r['observed_at_ms']<=observed]
        existing=max(candidates,key=lambda r:(r['observed_at_ms'],r['sequence'])) if candidates else None
        if existing:
            if event_type=='NEW' and existing['sequence']==int(event['sequence']) and existing['observed_at_ms']==observed:pass
            elif event_type!='NEW' and not existing['closed']:pass
            elif event_type!='NEW' and observed<=int(existing['last_seen_ms'] or existing['observed_at_ms']):continue
            else:existing=None
        if existing:
            existing['last_seen_ms']=max(last,int(existing['last_seen_ms'] or existing['observed_at_ms']))
            existing['closed']=int(existing['closed'] or closed)
            if not existing.get('_insert'):
                updates[(existing['zone_id'],existing['instance_id'],existing['boot_id'],existing['sequence'])]=existing
        else:
            row={**{k:event[k] for k in FIELDS},'zone_id':zone,'instance_id':instance,'boot_id':boot,
                 'sequence':int(event['sequence']),'observed_at_ms':observed,'last_seen_ms':last,
                 'closed':closed,'flow_key':key,'_insert':True}
            cache.setdefault(key,[]).append(row);inserts.append(row)
    count=0
    if inserts:
        columns=('zone_id','instance_id','boot_id','sequence','observed_at_ms',*FIELDS,'flow_key','last_seen_ms','closed')
        count=db.executemany('INSERT INTO outbound_nat_evidence ('+','.join(columns)+') VALUES ('+','.join('?' for _ in columns)+') ON CONFLICT DO NOTHING',
                             [tuple(r[k] for k in columns) for r in inserts]).rowcount
        if count<len(inserts):
            db.executemany("""UPDATE outbound_nat_evidence SET flow_key=?,last_seen_ms=?,closed=?
                WHERE zone_id=? AND instance_id=? AND boot_id=? AND sequence=? AND flow_key=''""",
                [(r['flow_key'],r['last_seen_ms'],r['closed'],r['zone_id'],r['instance_id'],r['boot_id'],r['sequence']) for r in inserts])
    if updates:
        db.executemany('UPDATE outbound_nat_evidence SET last_seen_ms=?,closed=? WHERE zone_id=? AND instance_id=? AND boot_id=? AND sequence=?',
                       [(r['last_seen_ms'],r['closed'],*identity) for identity,r in updates.items()])
    return count
