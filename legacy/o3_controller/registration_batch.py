"""Release only a completed failed registration subprocess's fenced claims."""
from __future__ import annotations


def release_failed_claims(store, zone_id, generation, operation_id, error):
    if generation <= 0:
        return 0
    operation_clause = 'operation_id IS NULL' if operation_id is None else 'operation_id=?'
    arguments = (zone_id,generation) if operation_id is None else (zone_id,generation,operation_id)
    with store.connect() as db:
        rows = db.execute("""SELECT mutation_key,claim_token,lease_epoch FROM panel_node_mutations
            WHERE zone_id=? AND generation=? AND status='running'
              AND claim_owner='register_nodes'
              AND """ + operation_clause, arguments).fetchall()
    released=0
    for row in rows:
        if store.transition_panel_node_mutation(
            row['mutation_key'],row['claim_token'],int(row['lease_epoch']),
            'failed',status='failed',error=error,
            verification={'registration_batch_failed':True,'customer_listeners':'unverified'},release=True,
        ):
            released+=1
    if released and operation_id:
        store.record_operation_event(operation_id,'failed',
            'Registration subprocess exited unsuccessfully; its remaining claims were released',
            level='error',details={'zone_id':zone_id,'generation':generation,'released_claims':released})
    return released


def run_registration(command, run, store, zone_id, operation_id):
    # _run's RuntimeError means the child has exited nonzero. Do not release on
    # timeout/transport exceptions: uncertain or live work keeps its fence.
    try:
        return run(command)
    except RuntimeError:
        generation=int(command[command.index('--generation')+1])
        detail='Registration subprocess failed; panel state requires verification before retry'
        release_failed_claims(store,zone_id,generation,operation_id,detail)
        # Child stdout can contain claim tokens; per-panel diagnostics already
        # live in the operation timeline. Never persist the JSON claim envelope.
        raise RuntimeError(detail) from None
