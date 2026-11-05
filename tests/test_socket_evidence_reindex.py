import gzip
import json
import pytest
from o3_controller.store import Store
from o3_controller.raw_access import RawArchive
from ops.scripts.reindex_socket_evidence import run
from test_outbound_attribution import NAT


def test_reindex_restores_archived_nat_without_rebilling_or_rewinding_cursor(tmp_path):
    store=Store(tmp_path/'state.sqlite');archive=RawArchive(tmp_path/'access-raw')
    payload=dict(version=2,node_id='zone',instance_id='instance',boot_id='boot',first_sequence=1,last_sequence=1,
                 events=[dict(sequence=1,observed_at_ms=10000,panel_id='',container_name='__host_conntrack__',raw_docker=json.dumps({'log':NAT}))])
    body=gzip.compress(json.dumps(payload).encode());archive.accept(body,payload);assert archive.process(store)==1
    with store.connect() as db:
        db.execute('DELETE FROM outbound_nat_evidence');db.execute('UPDATE access_evidence_budget SET retained_rows=0')
    assert run(store,'zone',15,100)['inserted']==1
    assert run(store,'zone',15,100)['inserted']==0
    with store.connect() as db:
        assert db.execute('SELECT last_sequence FROM access_log_ingest_cursors').fetchone()[0]==1
        assert db.execute('SELECT count(*) FROM access_log_hourly_dest').fetchone()[0]==0
        assert db.execute('SELECT count(*) FROM outbound_nat_evidence').fetchone()[0]==1
        assert db.execute('SELECT retained_rows FROM access_evidence_budget').fetchone()[0]==1
    next(tmp_path.glob('access-raw/*.gz')).write_bytes(b'corrupt')
    with pytest.raises(RuntimeError,match='checksum'):run(store,'zone',15,100)
