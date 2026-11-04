"""Fence manual server maintenance against the controller's normal job claims."""
from contextlib import contextmanager
from datetime import datetime, timezone
import secrets
import time
import uuid


@contextmanager
def server_maintenance(store, server_id):
    key='policy-apply:'+server_id+':'+uuid.uuid4().hex
    token=secrets.token_urlsafe(24);now=datetime.now(timezone.utc).isoformat();ms=int(time.time()*1000)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if db.execute("SELECT 1 FROM reconciliation_jobs WHERE exclusion_key=? AND status='running'",
                      ('zone:'+server_id,)).fetchone():
            raise RuntimeError('server already has an active writer')
        if db.execute("SELECT 1 FROM panel_node_mutations WHERE zone_id=? AND status='running' AND lease_expires_at_ms>?", (server_id,ms)).fetchone():
            raise RuntimeError('server already has an active panel mutation')
        db.execute("""INSERT INTO reconciliation_jobs
          (work_key,kind,lane,scope_type,scope_id,trigger,status,generation,claimed_generation,
           attempts,max_attempts,available_at_ms,created_at,updated_at,claimed_at,
           lease_expires_at_ms,claim_token,claim_owner,lease_epoch,exclusion_key)
          VALUES (?,'zone.reconcile','node','zone',?,'manual-policy','running',1,1,1,1,?,?,?,?,?,?,?,1,?)""",
          (key,server_id,ms,now,now,now,ms+900000,token,'manual-policy','zone:'+server_id))
    try:
        yield
    except Exception as exc:
        store.finish_reconciliation_job(key,1,claim_token=token,lease_epoch=1,error=str(exc))
        raise
    else:
        store.finish_reconciliation_job(key,1,claim_token=token,lease_epoch=1)
