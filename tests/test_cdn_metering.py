"""CDN receiver counters enter the canonical pipeline once, with reset baselines."""
from o3_controller.store import Store
from ops.integrations.cdn_metering.receiver import meters


def test_cdn_and_legacy_are_distinct_without_billing_outbound_hops(tmp_path):
    store = Store(tmp_path / 'meter.sqlite3')
    routes = [{'panel_id': 'kovira', 'container': 'worker', 'path': '/p/ztxjb0/uk/',
               'port': 48408, 'tag': 'bcdn-uk'}]
    item = meters(routes, {'worker': '172.31.0.16'},
                  'location ^~ /p/ztxjb0/uk/ { proxy_pass http://172.31.0.16:48408; }')[0]

    def sample(identity, value, *, edge=True):
        return {**item, 'meter_id': identity, 'edge_accounted': edge,
                'client_to_backend_bytes': value, 'backend_to_client_bytes': value * 2,
                'client_to_backend_packets': value // 10, 'backend_to_client_packets': value // 5}

    for now, value in [(300000, 1000), (330000, 2000)]:
        store.ingest_traffic('server', {'counter_epoch': 'cdn-generation',
            'counters': [sample(item['meter_id'], value)]}, now)
        store.ingest_traffic('server', {'counter_epoch': 'agent-generation',
            'counters': [sample('legacy-port', value), sample('outbound-hop', value, edge=False)]}, now)
    # Retrying a counter snapshot must never charge it again.
    assert store.ingest_traffic('server', {'counter_epoch': 'cdn-generation',
        'counters': [sample(item['meter_id'], 2000)]}, 330000) == 0
    total = store.traffic('total', 'kovira', 340000)['panels'][0]
    assert total['rx_bytes'] == 2000
    assert total['tx_bytes'] == 4000
    # A recreated ingress starts a baseline; old cumulative bytes are not rebilled.
    assert store.ingest_traffic('server', {'counter_epoch': 'recreated-ingress',
        'counters': [sample(item['meter_id'], 500)]}, 360000) == 0
    store.ingest_traffic('server', {'counter_epoch': 'recreated-ingress',
        'counters': [sample(item['meter_id'], 600)]}, 390000)
    total = store.traffic('total', 'kovira', 400000)['panels'][0]
    assert total['rx_bytes'] == 2100
    assert total['tx_bytes'] == 4200
