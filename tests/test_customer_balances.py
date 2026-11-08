import json
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from o3_controller.customer_balances import CustomerBalances, amount_units
from o3_controller.store import Store
from test_account_auth import request, root_authorization, settings
from o3_controller.app import create_app
from test_traffic_metering import payload


@pytest.fixture
def billing(tmp_path):
    store = Store(tmp_path / 'billing.sqlite3')
    for pid in ('fardad', 'premium', 'aex'):
        store.upsert_panel({'id': pid, 'name': pid, 'base_url': 'https://example.test'})
    balances = CustomerBalances(store)
    balances.initialize()
    store.save_controller_setting('customer_usage_billing', {'enabled': True, 'rate_per_tb': '1.25', 'bytes_per_tb': 10**12})
    balances.save_customer('fardad', 'Fardad', ['fardad', 'premium'])
    balances.save_customer('aex', 'AEX', ['aex'])
    return balances


def apply(billing, kind, amount, key, account='fardad'):
    return billing.adjust(account, {'kind': kind, 'amount': amount, 'reason': 'manual adjustment',
                                   'idempotency_key': key}, 'root')


def test_bonus_first_charge_and_cash_debt(billing):
    apply(billing, 'credit', '100', 'deposit-1')
    apply(billing, 'bonus_credit', '20', 'bonus-001')
    r = apply(billing, 'charge', '10', 'charge-1')
    assert r['wallet']['cash'] == '100.000000'
    assert r['wallet']['bonus'] == '10.000000'
    r = apply(billing, 'charge', '120', 'charge-2')
    assert r['wallet']['cash'] == '-10.000000'
    assert r['wallet']['bonus'] == '0.000000'
    assert r['wallet']['status'] == 'in-debt'
    assert {p['panel_id'] for p in r['wallet']['panels']} == {'fardad', 'premium'}
    apply(billing, 'credit', '15', 'deposit-2')
    assert billing.read('fardad')['wallet']['status'] == 'green'
    assert billing.read('aex')['wallet']['cash'] == '0.000000'


def test_idempotency_and_failed_adjustment_rollback(billing):
    first = apply(billing, 'credit', '0.123456', 'deposit-1')
    again = apply(billing, 'credit', '0.123456', 'deposit-1')
    assert again['replayed'] is True
    assert again['transaction']['id'] == first['transaction']['id']
    with pytest.raises(ValueError, match='different adjustment'):
        apply(billing, 'credit', '10', 'deposit-1')
    with pytest.raises(ValueError, match='exceeds'):
        apply(billing, 'bonus_debit', '1', 'invalid-1')
    assert len(billing.read('fardad')['transactions']) == 1


@pytest.mark.parametrize('value', ['0', '-1', 'NaN', 'Infinity', '0.0000001', '1000000001', 1, None])
def test_invalid_money(value):
    with pytest.raises(ValueError):
        amount_units(value)


def test_concurrent_duplicate_and_distinct_debits(billing):
    with ThreadPoolExecutor(max_workers=6) as pool:
        rows = list(pool.map(lambda _: apply(billing, 'debit', '1', 'duplicate'), range(6)))
    assert sum(not r['replayed'] for r in rows) == 1
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(lambda i: apply(billing, 'debit', '1', f'charge-{i}'), range(6)))
    assert billing.read('fardad')['wallet']['cash'] == '-7.000000'


def test_usage_is_scoped_edge_only_and_not_additive(billing):
    now = int(time.time() * 1000)
    for edge, zone in [(True, 'edge'), (False, 'hop')]:
        billing.store.ingest_traffic(zone, payload('a', 100, 200, edge=edge), now - 60000)
        billing.store.ingest_traffic(zone, payload('a', 160, 290, edge=edge), now - 30000)
    for view in ('hour', 'day', 'week', 'month'):
        usage = billing.usage('fardad', view, None)
        assert usage['rx_bytes'] == 60
        assert usage['tx_bytes'] == 90
        assert usage['metering_complete'] is False
        assert {r['panel_id'] for r in usage['panels']} == {'fardad', 'premium'}
    with pytest.raises(PermissionError):
        billing.usage('aex', 'day', 'premium')
    assert billing.usage('aex', 'day', None)['series'] == []
    assert billing.read('fardad')['transactions'] == []


def test_customer_mapping_rejects_overlapping_panel_ownership(billing):
    with pytest.raises(ValueError, match='already belongs'):
        billing.save_customer('aex', 'AEX', ['premium'])
    assert billing.panels('aex') == [{'panel_id': 'aex', 'name': 'aex'}]


def test_routes_root_only_adjustments_scoped_reads(tmp_path):
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    for pid in ('premium', 'aex'):
        store.upsert_panel({'id': pid, 'name': pid, 'base_url': 'https://example.test'})
    root = root_authorization()
    status, _, body = request(app, 'POST', '/app/api/v1/admin/accounts', headers=root,
        body={'name': 'Fardad', 'panel_ids': ['premium']})
    assert status in (200, 201)
    created = json.loads(body)
    # Account creation returns a one-time credential; never log it.
    token = created['token']
    account_id = created['account']['account_id']
    scoped = {'authorization': 'Bearer ' + token}
    profiles = CustomerBalances(store)
    profiles.save_customer('fardad', 'Fardad', ['premium'], account_id)
    profiles.save_customer('aex', 'AEX', ['aex'])
    status, _, body = request(app, 'GET', '/app/api/v1/billing', headers=scoped)
    assert status == 200
    assert json.loads(body)['wallet']['account_id'] == 'fardad'
    for path in ('/app/api/v1/billing?account_id=aex', '/app/api/v1/admin/billing'):
        assert request(app, 'GET', path, headers=scoped)[0] == 403
    assert request(app, 'GET', '/app/api/v1/billing/usage?panel_id=aex', headers=scoped)[0] == 403
    data = {'kind': 'credit', 'amount': '100', 'reason': 'manual top up', 'idempotency_key': 'deposit-001'}
    path = '/app/api/v1/admin/billing/fardad/adjustments'
    assert request(app, 'POST', path, headers=scoped, body=data)[0] == 403
    status, _, body = request(app, 'POST', path, headers=root, body=data)
    assert status == 200
    assert json.loads(body)['wallet']['cash'] == '100.000000'
    assert request(app, 'GET', '/app/api/v1/billing')[0] == 401


def set_total(billing, pid, value):
    now = int(time.time()*1000)
    with billing.store.connect() as db:
        db.execute('''INSERT INTO panel_traffic_totals
            (panel_id,first_seen_ms,last_seen_ms,rx_bytes,tx_bytes,rx_packets,tx_packets)
            VALUES (?,?,?,0,?,0,0) ON CONFLICT(panel_id) DO UPDATE SET
            tx_bytes=excluded.tx_bytes,last_seen_ms=excluded.last_seen_ms''', (pid,now,now,value))


def test_historical_and_incremental_panel_charges_share_wallet(billing):
    from o3_controller.customer_reconciliation import CustomerReconciliation
    r = CustomerReconciliation(billing.store)
    r.initialize()
    set_total(billing, 'fardad', 10*10**12)
    set_total(billing, 'premium', 4*10**12)
    r.run()
    wallet = billing.read('fardad')
    assert wallet['wallet']['cash'] == '-17.500000'
    assert {t['panel_id']:t['amount'] for t in wallet['transactions']} == {'fardad':'12.500000','premium':'5.000000'}
    r.run()
    assert len(billing.read('fardad')['transactions']) == 2
    apply(billing, 'credit', '20', 'payment-1')
    apply(billing, 'bonus_credit', '2', 'bonus-001')
    set_total(billing, 'premium', 6*10**12)
    r.run()
    wallet = billing.read('fardad')['wallet']
    assert wallet['cash'] == '2.000000' and wallet['bonus'] == '0.000000'


def test_reconciliation_concurrency_rounding_reset_and_rollback(billing, monkeypatch):
    from o3_controller.customer_reconciliation import CustomerReconciliation
    r = CustomerReconciliation(billing.store);r.initialize()
    set_total(billing, 'premium', 800_001)
    with ThreadPoolExecutor(max_workers=4) as pool:list(pool.map(lambda _:r.run(),range(4)))
    assert billing.read('fardad')['wallet']['cash'] == '-0.000001'
    set_total(billing, 'premium', 1_599_999);r.run()
    assert len(billing.read('fardad')['transactions']) == 1
    set_total(billing, 'premium', 1_600_000);r.run()
    assert billing.read('fardad')['wallet']['cash'] == '-0.000002'
    set_total(billing, 'premium', 0)
    with pytest.raises(RuntimeError,match='decreased'):r.run()
    set_total(billing, 'premium', 10**12)
    original = r.balances.adjust
    def crash(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError('crash after debit before checkpoint')
    monkeypatch.setattr(r.balances,'adjust',crash)
    with pytest.raises(RuntimeError,match='crash'):r.run()
    assert billing.read('fardad')['wallet']['cash'] == '-0.000002'
    monkeypatch.setattr(r.balances,'adjust',original)
    r.run()
    assert billing.read('fardad')['wallet']['cash'] == '-1.250000'


def test_pre_metering_history_is_charged_once_and_overlap_rejected(billing):
    from o3_controller.customer_reconciliation import CustomerReconciliation
    r=CustomerReconciliation(billing.store);r.initialize()
    set_total(billing,'premium',10**12)
    with billing.store.connect() as db:
        start=db.execute("SELECT first_seen_ms FROM panel_traffic_totals WHERE panel_id='premium'").fetchone()['first_seen_ms']
    billing.store.upsert_panel_traffic_history('premium','audited-pre-metering',
        first_seen_ms=start-100000,last_seen_ms=start-1,cutoff_ms=start-1,
        rx_bytes=0,tx_bytes=10**12,sample_count=1)
    r.run();r.run()
    assert billing.read('fardad')['wallet']['cash']=='-2.500000'
    with billing.store.connect() as db:
        db.execute("UPDATE panel_traffic_history SET cutoff_ms=? WHERE panel_id='premium'",(start+1,))
    with pytest.raises(RuntimeError,match='overlaps'):r.run()


def test_dated_opening_balance_preserves_charges_and_reallocates_bonus(billing):
    import runpy
    from pathlib import Path
    from o3_controller.customer_reconciliation import CustomerReconciliation
    importer=runpy.run_path(str(Path(__file__).parents[1]/'ops/scripts/import_customer_opening_balance.py'))['import_opening']
    billing.save_customer('fardad','Fardad',['premium'])
    cutoff=int(time.time()*1000)//300000*300000-86400000
    billing.store.ingest_traffic('edge',payload('a',0,0),cutoff-600000)
    billing.store.ingest_traffic('edge',payload('a',0,10),cutoff-570000)
    billing.store.ingest_traffic('edge',payload('a',0,20),cutoff+30000)
    with billing.store.connect() as db:
        db.execute('UPDATE traffic_meter_5m SET tx_bytes=CASE WHEN bucket_ms<? THEN ? ELSE ? END', (cutoff,10**12,18_200_000_000_000))
    set_total(billing,'premium',19_200_000_000_000)
    r=CustomerReconciliation(billing.store);r.initialize();r.run()
    args=dict(account_id='fardad',panel_id='premium',cutoff_ms=cutoff,
              settled_tb='33.1',cash='33.5',bonus='3.35')
    preview=importer(billing.store,**args)
    assert preview['resulting_cash']=='14.100000'
    before=len(billing.read('fardad')['transactions'])
    assert before==1
    result=importer(billing.store,**args,apply=True)
    assert result['status']=='applied'
    wallet=billing.read('fardad')
    assert wallet['wallet']['cash']=='14.100000'
    assert wallet['wallet']['bonus']=='0.000000'
    assert wallet['panel_charges'][0]['charged']=='24.000000'
    assert wallet['panel_charges'][0]['bonus_consumed']=='3.350000'
    count=len(wallet['transactions'])
    assert importer(billing.store,**args,apply=True)['status']=='already_imported'
    r.run()
    assert len(billing.read('fardad')['transactions'])==count
    set_total(billing,'premium',20_200_000_000_000)
    r.run()
    assert billing.read('fardad')['wallet']['cash']=='12.850000'


def test_opening_balance_includes_inactive_sibling_panel_history(billing):
    import runpy
    from pathlib import Path
    from o3_controller.customer_reconciliation import CustomerReconciliation
    importer=runpy.run_path(str(Path(__file__).parents[1]/'ops/scripts/import_customer_opening_balance.py'))['import_opening']
    cutoff=int(time.time()*1000)//300000*300000-86400000
    billing.store.ingest_traffic('edge',payload('a',0,0),cutoff-600000)
    billing.store.ingest_traffic('edge',payload('a',0,10),cutoff-570000)
    set_total(billing,'premium',10**12)
    set_total(billing,'fardad',2*10**12)
    with billing.store.connect() as db:
        db.execute("UPDATE panel_traffic_totals SET last_seen_ms=? WHERE panel_id='fardad'",(cutoff-1,))
    r=CustomerReconciliation(billing.store);r.initialize();r.run()
    result=importer(billing.store,account_id='fardad',panel_id='premium',cutoff_ms=cutoff,
                   settled_tb='37',cash='100',bonus='20',apply=True)
    assert result['pre_cutoff_recorded_charges']=='3.750000'
    assert result['other_panels_pre_cutoff_charges']=={'fardad':'2.500000'}
    assert billing.read('fardad')['wallet']['cash']=='100.000000'
    assert billing.read('fardad')['wallet']['bonus']=='20.000000'


def test_wallet_panel_rows_are_billed_checkpoints_not_live_usage(billing):
    from o3_controller.customer_reconciliation import CustomerReconciliation
    runner=CustomerReconciliation(billing.store);runner.initialize()
    set_total(billing,'premium',10**12)
    initial=billing.read('fardad')['wallet']
    assert all(p['billed_bytes'] is None for p in initial['panels'])
    runner.run()
    before=billing.read('fardad')['wallet']
    panel=next(p for p in before['panels'] if p['panel_id']=='premium')
    assert panel['billed_bytes']==10**12 and panel['charged']=='1.250000'
    assert panel['reconciled_at']
    set_total(billing,'premium',2*10**12)
    # New telemetry cannot change the Account card before billing commits.
    assert billing.read('fardad')['wallet']==before
    runner.run()
    after=billing.read('fardad')['wallet']
    assert after['cash']=='-2.500000'
    assert next(p for p in after['panels'] if p['panel_id']=='premium')['billed_bytes']==2*10**12
