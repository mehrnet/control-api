#!/usr/bin/env python3
"""Rebuild only socket/NAT indexes from verified controller-owned raw archives."""
import argparse
import hashlib
import json
import time
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.raw_access import RawArchive, decode
from o3_controller.raw_access_parser import parse_records
from o3_controller import access_evidence


def run(store,zone,minutes,maximum):
    archive=RawArchive(store.path.parent/'access-raw')
    with store.connect() as db:
        identities=db.execute('SELECT instance_id,boot_id FROM access_log_ingest_cursors WHERE zone_id=?',(zone,)).fetchall()
    streams=[hashlib.sha256(json.dumps([zone,row['instance_id'],row['boot_id']]).encode()).hexdigest() for row in identities]
    if not streams:return {'files':0,'inserted':0}
    with archive.connect() as db:
        rows=db.execute('SELECT id,digest FROM batches WHERE stream IN ('+','.join('?' for _ in streams)+') AND received>=? ORDER BY received LIMIT ?',
                        (*streams,int(time.time()*1000)-minutes*60000,maximum+1)).fetchall()
    if len(rows)>maximum:raise RuntimeError('bounded replay exceeded; narrow the window')
    inserted=0
    settings=store.access_log_settings()
    if not settings['evidence_enabled']:raise RuntimeError('evidence indexing is disabled')
    for identity,digest in rows:
        body=(archive.root/(identity+'.json.gz')).read_bytes()
        if hashlib.sha256(body).hexdigest()!=digest:raise RuntimeError('raw archive checksum mismatch')
        payload=decode(body)
        if payload['node_id']!=zone:raise RuntimeError('raw stream identity mismatch')
        events=[e for e in parse_records(payload) if e.get('kind') in ('conntrack_nat','xray_socket_open')]
        if not events:continue
        with store.connect() as db:
            if store.is_postgres:
                db.execute('SELECT pg_advisory_xact_lock(hashtext(?))',
                           (f"o3-access:{zone}:{payload['instance_id']}:{payload['boot_id']}",))
            count=sum(access_evidence.persist(db,zone,payload['instance_id'],payload['boot_id'],e,int(time.time()*1000)) for e in events)
            access_evidence.reserve(db,count,settings['evidence_max_rows'])
            inserted+=count
    store.record_audit_event(actor_id='operator',actor_role='root',action='access.socket-evidence.reindex',resource_type='server',resource_id=zone,
                            reason='Rebuilt indexes from immutable raw gzip; ingest cursors and billing untouched',details={'files':len(rows),'inserted':inserted})
    return {'files':len(rows),'inserted':inserted}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--server',required=True)
    p.add_argument('--minutes',type=int,default=15);p.add_argument('--max-files',type=int,default=2000)
    a=p.parse_args()
    if not 1<=a.minutes<=60 or not 1<=a.max_files<=5000:raise SystemExit('replay bounds exceeded')
    c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False)
    print(json.dumps(run(s,a.server,a.minutes,a.max_files)))
