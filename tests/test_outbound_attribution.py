import json
import pytest
from o3_controller.store import Store
from o3_controller.raw_access_parser import parse_records
from o3_controller import access_evidence
from o3_controller.outbound_attribution import parse_conntrack, correlate

NAT = '[NEW] tcp 6 120 SYN_SENT src=172.30.1.2 dst=8.8.8.8 sport=41000 dport=443 [UNREPLIED] src=8.8.8.8 dst=89.167.44.187 sport=443 dport=51000 mark=0 id=789'


def records():
    socket=dict(version=1,kind='xray_socket_open',user_key='actual.email',pid=12,process_started=123,
                session_id=45,observed_at_ms=10000,network='tcp',inbound_tag='in',local_ip='172.30.1.2',
                local_port=41000,destination='8.8.8.8',destination_port=443)
    return parse_records(dict(events=[dict(sequence=i+1,observed_at_ms=10000,panel_id='panel' if i==0 else '',
        container_name='worker' if i==0 else '__host_conntrack__',raw_docker=json.dumps({'log':line}))
        for i,line in enumerate(['O3_SOCKET '+json.dumps(socket),NAT])]))


def test_parser_retains_authenticated_socket_and_exact_snat_tuple():
    socket,nat=records()
    assert socket['user_key']=='actual.email' and socket['local_port']==41000
    assert nat['public_port']==51000 and nat['conntrack_id']=='789'
    assert parse_conntrack(NAT.replace('dst=89.167.44.187','dst=10.0.0.1')) is None
    assert parse_conntrack(NAT.replace('sport=443 dport=51000','sport=80 dport=51000')) is None
    assert parse_conntrack(NAT.replace('id=789','')) is None


def test_exact_join_is_replay_safe_and_never_guesses(tmp_path):
    store=Store(tmp_path/'state.sqlite')
    events=records()
    store.ingest_access_log_batch('zone','instance','boot',events,1,2,10001)
    store.ingest_access_log_batch('zone','instance','boot',events,1,2,10001)
    with store.connect() as db:
        result=access_evidence.search(db,zone_id='zone',start_ms=9000,end_ms=11000)
        assert len(result['records'])==1
        assert result['records'][0]['outbound_attribution']['public_port']==51000
        assert result['outbound_public_tuple_available']
        record=result['records'][0]
        wrong={**record,'boot_id':'another-boot'}
        assert not correlate(db,wrong)['verified']
        db.execute('UPDATE outbound_nat_evidence SET destination_port=80')
        assert correlate(db,record)['status']=='missing_nat'


def test_tuple_reuse_is_ambiguous(tmp_path):
    store=Store(tmp_path/'state.sqlite')
    events=records()
    other={**events[0],'sequence':3,'user_key':'other.email'}
    store.ingest_access_log_batch('zone','instance','boot',events+[other],1,3,10001)
    with store.connect() as db:
        result=access_evidence.search(db,zone_id='zone',start_ms=9000,end_ms=11000)
        assert all(r['outbound_attribution']['status']=='ambiguous' for r in result['records'])


def test_nat_retention_releases_budget(tmp_path):
    store=Store(tmp_path/'state.sqlite')
    store.ingest_access_log_batch('zone','instance','boot',records(),1,2,10001)
    with store.connect() as db:
        access_evidence.prune(db,now_ms=10000000,retention_hours=1,max_rows=1000,check_quota=False)
        assert db.execute('SELECT count(*) FROM outbound_nat_evidence').fetchone()[0]==0
        assert db.execute('SELECT retained_rows FROM access_evidence_budget').fetchone()[0]==0


def test_public_tuple_lookup_only_returns_correlated_user(tmp_path):
    from o3_controller.outbound_attribution import lookup
    store=Store(tmp_path/'state.sqlite')
    store.ingest_access_log_batch('zone','instance','boot',records(),1,2,10001)
    with store.connect() as db:
        result=lookup(db,public_ip='89.167.44.187',public_port=51000,start_ms=9000,end_ms=11000)
        assert result['records'][0]['event']['user_key']=='actual.email'
        assert not lookup(db,public_ip='89.167.44.187',public_port=51001,start_ms=9000,end_ms=11000)['records']


def test_nat_index_quota_reclaims_headroom_without_expiring_raw(tmp_path):
    store=Store(tmp_path/'state.sqlite')
    nat=records()[1]
    rows=[{**nat,'sequence':seq,'conntrack_id':str(seq)} for seq in range(1,1001)]
    store.ingest_access_log_batch('zone','instance','boot',rows,1,1000,10001)
    with store.connect() as db:
        report=access_evidence.prune(db,now_ms=11000,retention_hours=72,max_rows=1000,check_quota=True)
        assert report['evidence_quota_removed_rows']==100
        assert db.execute('SELECT retained_rows FROM access_evidence_budget').fetchone()[0]==900


def test_udp_wildcard_binds_resolve_only_with_unique_kernel_tuple(tmp_path):
    from o3_controller.outbound_attribution import parse_socket
    store=Store(tmp_path/'state.sqlite')
    socket,nat=records()
    socket.update(network='udp',local_ip='0.0.0.0',local_addresses=['172.30.1.2'])
    nat.update(network='udp')
    # Datagram evidence may bind a wildcard, but its namespace's actual addresses are explicit.
    parsed=parse_socket('O3_SOCKET '+json.dumps({**socket,'version':1}))
    assert parsed['local_addresses']==['172.30.1.2']
    assert parse_socket('O3_SOCKET '+json.dumps({**socket,'version':1,'local_addresses':[]})) is None
    assert parse_conntrack(NAT.replace('tcp 6 120 SYN_SENT','udp 17 30'))['network']=='udp'
    store.ingest_access_log_batch('zone','instance','boot',[socket,nat],1,2,10001)
    with store.connect() as db:
        r=access_evidence.search(db,zone_id='zone',start_ms=9000,end_ms=11000)['records'][0]
        assert r['outbound_attribution']['status']=='correlated_udp'
        assert r['outbound_attribution']['local_ip']=='172.30.1.2'
        other={**nat,'sequence':3,'conntrack_id':'different','public_port':52000}
        from o3_controller.outbound_attribution import persist
        persist(db,'zone','instance','boot',other)
        assert correlate(db,r)['status']=='ambiguous'


def test_recent_nat_is_not_sacrificed_to_older_access_index_quota(tmp_path):
    store=Store(tmp_path/'state.sqlite')
    socket,nat=records()
    events=[{**socket,'sequence':n,'observed_at_ms':1000+n} for n in range(1,1000)]
    nat.update(sequence=1000,observed_at_ms=5000)
    store.ingest_access_log_batch('zone','instance','boot',events+[nat],1,1000,10001)
    with store.connect() as db:
        access_evidence.prune(db,now_ms=11000,retention_hours=72,max_rows=1000,check_quota=True)
        assert db.execute('SELECT count(*) FROM outbound_nat_evidence').fetchone()[0]==1
        assert db.execute('SELECT count(*) FROM access_session_evidence').fetchone()[0]==899
        assert db.execute('SELECT retained_rows FROM access_evidence_budget').fetchone()[0]==900


def test_kernel_state_chatter_becomes_one_lifetime_not_eight_index_rows(tmp_path):
    store=Store(tmp_path/'state.sqlite')
    events=[]
    for seq,(kind,observed) in enumerate([('NEW',10000),('UPDATE',10500),('DESTROY',11000)],1):
        events.append(dict(sequence=seq,observed_at_ms=observed,panel_id='',container_name='__host_conntrack__',
                           raw_docker=json.dumps({'log':NAT.replace('[NEW]','['+kind+']')})))
    parsed=parse_records({'events':events})
    assert len(parsed)==1 and parsed[0]['last_seen_ms']==11000 and parsed[0]['nat_closed']
    store.ingest_access_log_batch('zone','instance','boot',parsed,1,3,11001)
    nat=records()[1];nat.update(sequence=4,observed_at_ms=15000)
    store.ingest_access_log_batch('zone','instance','boot',[nat],4,4,15001)
    nat.update(sequence=5,observed_at_ms=15500,conntrack_event='UPDATE',last_seen_ms=15500)
    store.ingest_access_log_batch('zone','instance','boot',[nat],5,5,15501)
    with store.connect() as db:
        rows=db.execute('SELECT observed_at_ms,last_seen_ms,closed FROM outbound_nat_evidence ORDER BY observed_at_ms').fetchall()
        assert [tuple(row) for row in rows]==[(10000,11000,1),(15000,15500,0)]
        assert db.execute('SELECT retained_rows FROM access_evidence_budget').fetchone()[0]==2
        assert db.execute('SELECT last_sequence FROM access_log_ingest_cursors').fetchone()[0]==5


def test_reused_kernel_id_in_overlapping_time_tolerance_is_ambiguous(tmp_path):
    store=Store(tmp_path/'state.sqlite')
    socket,nat=records();socket['observed_at_ms']=12000
    first={**nat,'sequence':2,'observed_at_ms':10000,'last_seen_ms':11000,'nat_closed':True}
    second={**nat,'sequence':3,'observed_at_ms':12500}
    store.ingest_access_log_batch('zone','instance','boot',[socket,first,second],1,3,12501)
    with store.connect() as db:
        r=access_evidence.search(db,zone_id='zone',start_ms=9000,end_ms=13000)['records'][0]
        assert r['outbound_attribution']['status']=='ambiguous'


def test_public_port_lookup_uses_observed_connection_lifetime(tmp_path):
    from o3_controller.outbound_attribution import lookup
    store=Store(tmp_path/'state.sqlite')
    socket,nat=records();nat.update(last_seen_ms=20000,nat_closed=True)
    store.ingest_access_log_batch('zone','instance','boot',[socket,nat],1,2,20001)
    with store.connect() as db:
        result=lookup(db,public_ip='89.167.44.187',public_port=51000,start_ms=19000,end_ms=19500)
        assert result['records'][0]['event']['user_key']=='actual.email'
        assert result['records'][0]['event']['outbound_public_tuple_verified'] is True
        assert not lookup(db,public_ip='89.167.44.187',public_port=51000,start_ms=23000,end_ms=23500)['records']
        assert access_evidence.status(db)['public_egress_correlation_available'] is True


def test_nat_batch_uses_bounded_database_roundtrips(tmp_path):
    from o3_controller.nat_lifetimes import persist_batch
    store=Store(tmp_path/'state.sqlite');nat=records()[1]
    class Counted:
        calls=0
        def __init__(self,db):self.db=db
        def execute(self,*args):self.calls+=1;return self.db.execute(*args)
        def executemany(self,*args):self.calls+=1;return self.db.executemany(*args)
    events=[{**nat,'sequence':n,'conntrack_id':str(n)} for n in range(1,1001)]
    with store.connect() as db:
        counted=Counted(db)
        assert persist_batch(counted,'zone','instance','boot',events)==1000
        assert counted.calls==2  # One indexed fetch plus one pipelined insert.
        for event in events:event.update(conntrack_event='DESTROY',observed_at_ms=11000,last_seen_ms=11000,sequence=event['sequence']+1000)
        counted.calls=0
        assert persist_batch(counted,'zone','instance','boot',events)==0
        assert counted.calls==2
        assert db.execute('SELECT count(*) FROM outbound_nat_evidence WHERE closed=1').fetchone()[0]==1000


def test_nat_uses_kernel_timestamp_even_if_capture_delivery_is_delayed():
    row=parse_conntrack('[1793866847.656297] '+NAT)
    assert row['observed_at_ms']==1793866847656
    parsed=parse_records({'events':[dict(sequence=1,observed_at_ms=1793866900000,panel_id='',container_name='__host_conntrack__',
                                         raw_docker=json.dumps({'log':'[1793866847.656297] '+NAT,'time':'2026-11-05T08:21:00Z'}))]})
    assert parsed[0]['observed_at_ms']==1793866847656


def test_unrelated_access_volume_cannot_hide_a_unique_socket_match(tmp_path):
    from o3_controller.outbound_attribution import lookup
    store=Store(tmp_path/'state.sqlite');socket,nat=records()
    # More ordinary access records than the bounded socket collision window.
    # These are not outbound socket claims and must not consume that bound.
    normal=[{**socket,'sequence':n,'kind':'authenticated_xray_access','outcome':'accepted'} for n in range(1,10021)]
    for start in range(0,len(normal),2000):
        batch=normal[start:start+2000]
        store.ingest_access_log_batch('zone','instance','boot',batch,batch[0]['sequence'],batch[-1]['sequence'],10001)
    socket['sequence']=10021;nat['sequence']=10022
    store.ingest_access_log_batch('zone','instance','boot',[socket,nat],10021,10022,10001)
    with store.connect() as db:
        result=lookup(db,public_ip='89.167.44.187',public_port=51000,start_ms=9000,end_ms=11000)
        assert len(result['records'])==1 and not result['truncated']
        assert result['records'][0]['event']['user_key']=='actual.email'
        assert result['records'][0]['outbound_attribution']['verified']
