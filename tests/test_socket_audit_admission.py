"""Capture failure pauses deployment; only service failure rolls it back."""
import json
from copy import deepcopy
from unittest.mock import Mock

import pytest
from ops.scripts import apply_worker_socket_audit as admission
from test_worker_socket_audit import worker, profile


@pytest.mark.parametrize('runtime_failure', [False, True])
def test_capture_failure_does_not_restart_healthy_worker(tmp_path, monkeypatch, runtime_failure):
    server='test-server';name='o3-p1-panel'
    path=tmp_path/'desired'/server/'desired.json';path.parent.mkdir(parents=True)
    original={'generation':1,'plan_id':1,'containers':[worker()], 'routes':[]}
    path.write_text(json.dumps(original))
    db=Mock();db.__enter__=Mock(return_value=db);db.__exit__=Mock(return_value=False)
    store=Mock(path=tmp_path/'state.db');store.connect.return_value=db
    store.zone_connection.return_value={'role':'physical'}
    status={'generation':1,'state_hash':'baseline','runtime_healthy':True,
            'data_plane_complete':True,'capabilities':['xray-private-socket-source-v1']}
    responses=iter([status,{'hash':'baseline'}, {'containers':[{'target':name,'kind':'replace-container'}]}])
    monkeypatch.setattr(admission,'_agent_request',lambda *a,**kw:next(responses))
    changes=[]
    monkeypatch.setattr(admission,'_apply_agent_state',lambda zone,state,path:changes.append(deepcopy(state)))
    convergence=Mock(return_value=status,side_effect=[RuntimeError('listeners failed'),None] if runtime_failure else None)
    monkeypatch.setattr(admission,'_wait_for_agent_convergence',convergence)
    monkeypatch.setattr(admission,'_wait_for_agent_idle',lambda *a,**kw:status)
    capture=Mock(side_effect=RuntimeError('capture missing'))
    monkeypatch.setattr(admission,'verify_capture_source',capture)
    staged={'workers':{name:{}},'profiles':{'sha256:image':{**profile(),'sink_version':1}}}
    with pytest.raises(RuntimeError, match='listeners failed' if runtime_failure else 'capture missing'):
        admission.apply(store,server,name,staged,True)
    assert len(changes)==(2 if runtime_failure else 1)
    if runtime_failure:
        assert changes[-1]['containers']==original['containers']
        capture.assert_not_called()
        store.mark_zone_plan_current.assert_not_called()
    else:
        assert changes[-1]['containers']!=original['containers']
        store.mark_zone_plan_current.assert_called_once()
        assert 'registration_hash' not in store.mark_zone_plan_current.call_args.kwargs
        assert store.record_audit_event.call_args.kwargs['action']=='worker.socket-audit.capture-pending'
