from datetime import datetime, timezone
import sqlite3
import pytest
from o3_controller.customer_tariffs import initialize, target, TB

CUTOFF = datetime(2026, 11, 9, 20, 30, tzinfo=timezone.utc)
POLICY = {'rate_per_tb':'1.25', 'scheduled_change':{'id':'nov10',
    'effective_at':CUTOFF.isoformat(), 'rate_per_tb':'1.75'}}


def test_boundary_preserves_history_and_later_rounding():
    db=sqlite3.connect(':memory:');db.row_factory=sqlite3.Row;initialize(db)
    before=datetime(2026,11,9,20,29,tzinfo=timezone.utc)
    assert target(db,'aex',100*TB,POLICY,now=before)==(125_000_000,'1.25')
    assert db.execute('SELECT COUNT(*) FROM customer_tariff_boundaries').fetchone()[0]==0
    assert target(db,'aex',102*TB,POLICY,now=CUTOFF,post_bytes=2*TB)==(128_500_000,'1.75')
    # The baseline survives rollup expiry and retry; lifetime history is not repriced.
    assert target(db,'aex',103*TB,POLICY,now=CUTOFF)==(130_250_000,'1.75')
    assert target(db,'aex',103*TB,POLICY,now=CUTOFF)==(130_250_000,'1.75')
    assert target(db,'premium',10*TB,POLICY,now=CUTOFF,post_bytes=0)==(12_500_000,'1.75')
    changed={**POLICY,'scheduled_change':{**POLICY['scheduled_change'],'rate_per_tb':'2'}}
    with pytest.raises(RuntimeError,match='immutable'):target(db,'aex',103*TB,changed,now=CUTOFF)


def test_refuses_impossible_boundary():
    db=sqlite3.connect(':memory:');db.row_factory=sqlite3.Row;initialize(db)
    with pytest.raises(RuntimeError,match='exceeds'):target(db,'aex',TB,POLICY,now=CUTOFF,post_bytes=2*TB)
