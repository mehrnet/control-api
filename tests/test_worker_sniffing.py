import json
from copy import deepcopy
from o3_controller.worker_sniffing import protected_sniffing,ensure_owned_inbound


def test_enabling_detection_preserves_destination_and_transport():
    before={'enabled':False,'routeOnly':False,'destOverride':['tls']}
    after=protected_sniffing(before)
    assert after['enabled'] and after['routeOnly'] and not after['metadataOnly']
    assert before['enabled'] is False
    assert protected_sniffing(after)==after


def test_existing_owned_copy_is_corrected_without_client_changes():
    item={'id':9,'nodeId':3,'port':443,'protocol':'vless','settings':'{"clients":[{"id":"keep"}]}',
          'streamSettings':'{"security":"reality"}','sniffing':'{}'}
    original=deepcopy(item); calls=[]
    class Session:
        def call(self,path,method="GET",value=None):
            if path.endswith('/list'):return [{**item,"sniffing":calls[-1][2]['sniffing']}]
            calls.append((path,method,value))
    assert ensure_owned_inbound(Session(),item,tuple(item))
    payload=calls[0][2]
    assert calls[0][0]=='/panel/api/inbounds/update/9'
    for field in ('port','nodeId','settings','streamSettings'):assert payload[field]==original[field]
    item['sniffing']=payload['sniffing']
    assert not ensure_owned_inbound(Session(),item,tuple(item))
    assert len(calls)==1


def test_maintenance_blocks_other_zone_and_core_writers(tmp_path):
    import pytest
    from o3_controller.store import Store
    from o3_controller.maintenance_lease import server_maintenance
    store=Store(tmp_path/'test.db')
    with server_maintenance(store,'sv1'):
        with pytest.raises(RuntimeError,match='active writer'):
            with server_maintenance(store,'sv1'):pass
        assert store.claim_panel_node_mutation('p','sv1','core',generation=1,
            idempotency_key='x',desired_hash='a') is None
        assert store.claim_reconciliation_job('node') is None
    with server_maintenance(store,'sv1'):pass
