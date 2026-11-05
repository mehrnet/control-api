import subprocess
import pytest
from o3_controller.store import Store
from o3_controller.registration_batch import run_registration,release_failed_claims


def test_failed_child_releases_only_its_own_claims_without_logging_tokens(tmp_path):
    store=Store(tmp_path/'state.sqlite')
    own=store.claim_panel_node_mutation('panel','zone','core',generation=10,idempotency_key='own',desired_hash='hash',owner='register_nodes')
    store.claim_panel_node_mutation('other','zone','core',generation=11,idempotency_key='other',desired_hash='hash',owner='register_nodes')
    store.claim_panel_node_mutation('panel','different','core',generation=10,idempotency_key='different',desired_hash='hash',owner='register_nodes')
    store.claim_panel_node_mutation('other-operation','zone','core',generation=10,idempotency_key='other-op',desired_hash='hash',owner='register_nodes',operation_id='different-operation')
    store.claim_panel_node_mutation('other-owner','zone','core',generation=10,idempotency_key='other-owner',desired_hash='hash',owner='different-writer')
    def child(_):raise RuntimeError('unsafe stdout claim_token='+own['claim_token'])
    with pytest.raises(RuntimeError,match='requires verification') as error:
        run_registration(['register','--generation','10'],child,store,'zone',None)
    assert own['claim_token'] not in str(error.value)
    with store.connect() as db:
        rows={r['mutation_key']:dict(r) for r in db.execute('SELECT * FROM panel_node_mutations').fetchall()}
    assert rows['panel:zone:core']['status']=='failed'
    assert rows['panel:zone:core']['claim_token'] is None
    assert rows['other:zone:core']['status']=='running'
    assert rows['panel:different:core']['status']=='running'
    assert rows['other-operation:zone:core']['status']=='running'
    assert rows['other-owner:zone:core']['status']=='running'
    assert release_failed_claims(store,'zone',10,None,'replay')==0


def test_success_and_uncertain_timeout_leave_claims_held(tmp_path):
    store=Store(tmp_path/'state.sqlite')
    store.claim_panel_node_mutation('panel','zone','core',generation=10,idempotency_key='key',desired_hash='hash',owner='register_nodes')
    command=['register','--generation','10']
    assert run_registration(command,lambda _:'success',store,'zone',None)=='success'
    def uncertain(_):raise subprocess.TimeoutExpired(command,1)
    with pytest.raises(subprocess.TimeoutExpired):run_registration(command,uncertain,store,'zone',None)
    with store.connect() as db:
        assert db.execute('SELECT status FROM panel_node_mutations').fetchone()[0]=='running'
