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
